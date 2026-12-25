//! Outbound transport adapters: Google `OAuth2` PKCE, Google Drive v3 ACL, 2-tier ADC Quota-Project auto-provisioner, and DNS-pinned SSRF fetcher.

pub mod adc_quota_project;
pub mod drive_client;
pub mod oauth;
pub mod ssrf_fetcher;

pub use adc_quota_project::{
    needs_adc_quota_project, sanitize_iam_user_email, sanitize_quota_project_id, AdcEndpointConfig,
    AdcQuotaProjectResolver, SponsorTokensProvider, DEFAULT_CRM_API_BASE,
    DEFAULT_SERVICEUSAGE_API_BASE, IAM_ROLE_SERVICE_USAGE_CONSUMER,
};
pub use drive_client::{
    escape_drive_query_literal, validate_drive_file_id, GoogleDriveV3Client,
    DEFAULT_DRIVE_API_BASE, DEFAULT_DRIVE_UPLOAD_BASE,
};
pub use oauth::{
    build_google_authorize_url, discover_local_oauth_client, generate_pkce_and_state,
    oauth_scopes_for_client, parse_rclone_conf, url_encode_component, DiscoveredOAuthClient,
    LiveGoogleOAuthClient, ADC_DRIVE_OAUTH_SCOPES, DEFAULT_TOKEN_URL, DEFAULT_USERINFO_URL,
    DRIVE_OAUTH_SCOPES, GOOGLE_AUTH_URL, GOOGLE_CLOUD_SDK_CLIENT_PREFIX, REMOTE_OOB_REDIRECT_URI,
};
pub use ssrf_fetcher::{is_forbidden_ssrf_ip, SsrfGuardedUrlFetcher};
