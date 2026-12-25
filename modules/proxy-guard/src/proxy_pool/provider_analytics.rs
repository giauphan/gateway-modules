//! Per-Provider Proxy Classification Analytics & SQLite-Persisted Dispatch Decisions.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).
//! Classifies upstream proxies per `(provider, country)` into actionable tiers
//! (`clean_static`, `probation_static`, `quarantined_static`, `residential_fallback`,
//! `datacenter_other`), tracks static-vs-RESI offload ratios, and persists recent lease decisions.

use super::identity::{now_epoch_secs, same_proxy_identity};
use super::provider_distribution::ProviderDistributionSnapshot;
use super::ProxyPool;
use crate::domain::{
    countries_match, is_resi_allowed_for_provider, normalize_optional_country_list,
    DispatchDecisionEntry, ProxyProductTier, ProxySelectionQuery, UpstreamProxy,
    MAX_DISPATCH_DECISIONS,
};
use crate::ports::ProxyPoolManagementPort;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn classify_proxy_tier_for_provider(
    proxy: &UpstreamProxy,
    snap: &ProviderDistributionSnapshot,
) -> (&'static str, &'static str, u8) {
    let score = snap.clean_score(proxy);
    match proxy.product_tier() {
        ProxyProductTier::StaticIp => {
            if snap.is_in_provider_cooldown(proxy) || snap.is_provider_degraded(proxy) || score < 55
            {
                ("static_ip", "quarantined_static", score)
            } else if score >= 80 {
                ("static_ip", "clean_static", score)
            } else {
                ("static_ip", "probation_static", score)
            }
        }
        ProxyProductTier::Residential => ("residential", "residential_fallback", score),
        ProxyProductTier::Other => ("other", "datacenter_other", score),
    }
}

fn proxy_matches_country_list(proxy: &UpstreamProxy, countries: &[String]) -> bool {
    if countries.is_empty() {
        return true;
    }
    if proxy.is_region_only() {
        return false;
    }
    proxy
        .country
        .as_deref()
        .is_some_and(|pc| countries.iter().any(|tc| countries_match(pc, tc)))
        || proxy.can_rotate_exit_session()
}

impl ProxyPool {
    pub(super) fn describe_lease_classification_impl(
        &self,
        proxy: &UpstreamProxy,
        query: &ProxySelectionQuery,
        applied_strategy: &str,
        timestamp_utc: String,
    ) -> Value {
        let now_secs = now_epoch_secs();
        let prov_label = query
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("global")
            .to_ascii_lowercase();
        let snap = self
            .provider_dist
            .snapshot_for_provider(query.provider.as_deref(), "");
        let (product_tier, selection_tier, clean_score) =
            classify_proxy_tier_for_provider(proxy, &snap);
        let req_ccs = query.normalized_countries();
        let pref_ccs = self.resolve_preferred_countries_for_query(query);
        let eval_ccs = if req_ccs.is_empty() {
            &pref_ccs
        } else {
            &req_ccs
        };
        let clean_static_available = self
            .proxies
            .read()
            .map(|list| {
                list.iter()
                    .filter(|p| {
                        p.enabled
                            && !p.is_auth_quarantined(now_secs)
                            && !p.is_in_cooldown(now_secs)
                            && p.product_tier() == ProxyProductTier::StaticIp
                            && proxy_matches_country_list(p, eval_ccs)
                            && classify_proxy_tier_for_provider(p, &snap).1 == "clean_static"
                    })
                    .count()
            })
            .unwrap_or(0);
        let resi_avoided = product_tier == "static_ip";
        let req_cc_label = if !req_ccs.is_empty() {
            req_ccs.join(",")
        } else if !pref_ccs.is_empty() {
            format!("*->{}", pref_ccs.join(","))
        } else {
            "*".to_string()
        };
        let reason = if resi_avoided {
            format!(
                "provider={prov_label} tier={selection_tier} score={clean_score} clean_static_avail={clean_static_available} (resi_avoided)"
            )
        } else {
            format!(
                "provider={prov_label} tier={selection_tier} score={clean_score} clean_static_avail={clean_static_available}"
            )
        };
        let entry = DispatchDecisionEntry {
            timestamp_utc,
            provider: prov_label,
            client_ip: query.client_ip.clone(),
            session_id: query.session_id.clone(),
            requested_country: req_cc_label,
            strategy: applied_strategy.to_string(),
            selected_proxy_id: proxy.id.clone(),
            selected_host: format!("{}:{}", proxy.host, proxy.port),
            selected_country: proxy.country.clone(),
            product_tier: product_tier.to_string(),
            selection_tier: selection_tier.to_string(),
            clean_score,
            clean_static_available,
            resi_avoided,
            reason: reason.clone(),
        };
        if let Err(e) = self.storage.append_dispatch_decision(&entry) {
            eprintln!("[proxy-guard] Warning: Failed to persist dispatch decision: {e}");
        }
        if let Ok(mut buf) = self.dispatch_decisions.write() {
            if buf.len() >= MAX_DISPATCH_DECISIONS {
                buf.pop_front();
            }
            buf.push_back(entry);
        }
        json!({
            "product_tier": product_tier,
            "selection_tier": selection_tier,
            "clean_score": clean_score,
            "clean_static_available": clean_static_available,
            "resi_avoided": resi_avoided,
            "reason": reason,
        })
    }

    fn load_recent_decisions_snapshot(
        &self,
        persisted_all: &[DispatchDecisionEntry],
        norm_prov_filter: Option<&str>,
        cap: usize,
    ) -> Vec<DispatchDecisionEntry> {
        if !persisted_all.is_empty() {
            return persisted_all
                .iter()
                .filter(|d| norm_prov_filter.is_none_or(|pf| d.provider.eq_ignore_ascii_case(pf)))
                .take(cap)
                .cloned()
                .collect();
        }
        self.dispatch_decisions
            .read()
            .map(|buf| {
                buf.iter()
                    .rev()
                    .filter(|d| {
                        norm_prov_filter.is_none_or(|pf| d.provider.eq_ignore_ascii_case(pf))
                    })
                    .take(cap)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) fn build_provider_analytics_impl(
        &self,
        provider_filter: Option<&str>,
        country_filter: Option<&str>,
        decision_limit: usize,
    ) -> Value {
        let now_secs = now_epoch_secs();
        let norm_prov_filter = provider_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let target_ccs = normalize_optional_country_list(country_filter);
        let proxies = self.list_proxies();
        let enabled_proxies: Vec<&UpstreamProxy> = proxies
            .iter()
            .filter(|p| p.enabled && proxy_matches_country_list(p, &target_ccs))
            .collect();
        let records = self.provider_dist.export_health_records();
        let persisted_decisions = self
            .storage
            .load_dispatch_decisions(None, MAX_DISPATCH_DECISIONS);
        let resi_allowed_list = self.get_resi_allowed_providers();
        let client_pref_map = self.get_client_preferred_countries();
        let provider_pref_map = self.get_provider_preferred_countries();

        let mut providers_set: BTreeSet<String> = BTreeSet::new();
        if let Some(ref pf) = norm_prov_filter {
            providers_set.insert(pf.clone());
        } else {
            for rec in &records {
                let p = rec.provider.trim().to_ascii_lowercase();
                if !p.is_empty() {
                    providers_set.insert(p);
                }
            }
            for d in &persisted_decisions {
                providers_set.insert(d.provider.clone());
            }
            if let Ok(buf) = self.dispatch_decisions.read() {
                for d in buf.iter() {
                    providers_set.insert(d.provider.clone());
                }
            }
            if providers_set.is_empty() {
                providers_set.insert("global".to_string());
            }
        }

        let mut provider_reports = Vec::with_capacity(providers_set.len());
        for prov in &providers_set {
            let prov_opt = (prov != "global").then_some(prov.as_str());
            let snap = self.provider_dist.snapshot_for_provider(prov_opt, "");
            let resi_allowed = is_resi_allowed_for_provider(prov_opt, &resi_allowed_list);

            let mut static_leases: u64 = 0;
            let mut residential_leases: u64 = 0;
            let mut other_leases: u64 = 0;
            let mut total_succ: u64 = 0;
            let mut total_fail: u64 = 0;

            for rec in records
                .iter()
                .filter(|r| r.provider.eq_ignore_ascii_case(prov))
            {
                total_succ = total_succ.saturating_add(rec.success_count);
                total_fail = total_fail.saturating_add(u64::from(rec.failure_count));
                let matched_px = proxies
                    .iter()
                    .find(|p| p.id == rec.proxy_id || same_proxy_identity(p, &rec.proxy_id));
                match matched_px.map(UpstreamProxy::product_tier) {
                    Some(ProxyProductTier::StaticIp) => {
                        static_leases = static_leases.saturating_add(rec.lease_count);
                    }
                    Some(ProxyProductTier::Residential) => {
                        residential_leases = residential_leases.saturating_add(rec.lease_count);
                    }
                    _ => {
                        if crate::domain::is_residential_provider_host(&rec.proxy_id) {
                            residential_leases = residential_leases.saturating_add(rec.lease_count);
                        } else if rec.proxy_id.contains("totallyacdn.com")
                            || rec.proxy_id.contains("surfshark.com")
                        {
                            static_leases = static_leases.saturating_add(rec.lease_count);
                        } else {
                            other_leases = other_leases.saturating_add(rec.lease_count);
                        }
                    }
                }
            }

            let total_leases = static_leases
                .saturating_add(residential_leases)
                .saturating_add(other_leases);
            let metered_or_static = static_leases.saturating_add(residential_leases);
            let static_offload_pct = if metered_or_static > 0 {
                ((static_leases as f64 / metered_or_static as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };

            let mut clean_static_count: usize = 0;
            let mut probation_static_count: usize = 0;
            let mut quarantined_static_count: usize = 0;
            let mut residential_count: usize = 0;
            let mut other_count: usize = 0;
            let mut clean_by_cc: BTreeMap<String, usize> = BTreeMap::new();
            let mut clean_candidates = Vec::new();
            let mut quarantined_list = Vec::new();

            for &px in &enabled_proxies {
                let (_, tier, score) = classify_proxy_tier_for_provider(px, &snap);
                let st = snap.find(px);
                let p_succ = st.map_or(0, |s| s.success_count);
                let p_fail = st.map_or(0, |s| s.failure_count);
                let p_leases = st.map_or(0, |s| s.lease_count);
                let p_seq = st.map_or(0, |s| s.last_leased_seq);
                let cd_rem = st
                    .and_then(|s| s.cooldown_until_epoch_secs)
                    .map(|exp| exp.saturating_sub(now_secs))
                    .unwrap_or(0);

                match tier {
                    "clean_static" => {
                        clean_static_count += 1;
                        let cc = px.country.clone().unwrap_or_else(|| "UNSET".to_string());
                        *clean_by_cc.entry(cc).or_insert(0) += 1;
                        clean_candidates.push((
                            snap.in_use_by_same_provider_other_client(px),
                            std::cmp::Reverse(score),
                            p_seq,
                            json!({
                                "id": px.id,
                                "host": format!("{}:{}", px.host, px.port),
                                "country": px.country,
                                "tier": tier,
                                "clean_score": score,
                                "provider_success_count": p_succ,
                                "provider_failure_count": p_fail,
                                "lease_count": p_leases,
                                "last_leased_seq": p_seq,
                            }),
                        ));
                    }
                    "probation_static" => {
                        probation_static_count += 1;
                    }
                    "quarantined_static" => {
                        quarantined_static_count += 1;
                        quarantined_list.push(json!({
                            "id": px.id,
                            "host": format!("{}:{}", px.host, px.port),
                            "country": px.country,
                            "clean_score": score,
                            "provider_success_count": p_succ,
                            "provider_failure_count": p_fail,
                            "cooldown_remaining_secs": cd_rem,
                        }));
                    }
                    "residential_fallback" => {
                        if resi_allowed {
                            residential_count += 1;
                        }
                    }
                    _ => {
                        other_count += 1;
                    }
                }
            }

            clean_candidates.sort_by_key(|a| (a.0, a.1, a.2));
            let recommended_static: Vec<Value> = clean_candidates
                .into_iter()
                .take(15)
                .map(|(_, _, _, v)| v)
                .collect();

            provider_reports.push((
                std::cmp::Reverse(total_leases),
                prov.clone(),
                json!({
                    "provider": prov,
                    "resi_allowed": resi_allowed,
                    "preferred_countries": provider_pref_map.get(prov),
                    "total_leases": total_leases,
                    "static_leases": static_leases,
                    "residential_leases": residential_leases,
                    "other_leases": other_leases,
                    "static_offload_pct": static_offload_pct,
                    "provider_success_count": total_succ,
                    "provider_failure_count": total_fail,
                    "tier_counts": {
                        "clean_static": clean_static_count,
                        "probation_static": probation_static_count,
                        "quarantined_static": quarantined_static_count,
                        "residential_fallback": residential_count,
                        "datacenter_other": other_count,
                    },
                    "clean_static_by_country": clean_by_cc,
                    "recommended_next_tier": if clean_static_count > 0 {
                        "clean_static"
                    } else if probation_static_count > 0 {
                        "probation_static"
                    } else if residential_count > 0 {
                        "residential_fallback"
                    } else {
                        "none"
                    },
                    "recommended_static_proxies": recommended_static,
                    "quarantined_static_proxies": quarantined_list,
                }),
            ));
        }

        provider_reports.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        let providers_json: Vec<Value> = provider_reports.into_iter().map(|(_, _, v)| v).collect();

        let cap = decision_limit.clamp(1, MAX_DISPATCH_DECISIONS);
        let recent_decisions = self.load_recent_decisions_snapshot(
            &persisted_decisions,
            norm_prov_filter.as_deref(),
            cap,
        );

        json!({
            "status": "ok",
            "strategy": self.get_strategy(),
            "resi_allowed_providers": resi_allowed_list,
            "client_preferred_countries": client_pref_map,
            "provider_preferred_countries": provider_pref_map,
            "country_filter": if target_ccs.is_empty() { Value::Null } else { json!(target_ccs) },
            "enabled_proxies_evaluated": enabled_proxies.len(),
            "total_proxies_registered": proxies.len(),
            "providers_count": providers_json.len(),
            "providers": providers_json,
            "recent_dispatch_decisions": recent_decisions,
        })
    }
}
