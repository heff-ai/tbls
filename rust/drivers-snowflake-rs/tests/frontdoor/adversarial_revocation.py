#!/usr/bin/env python3
"""Independent verification (2026-12-11) of the OCSP / CRL / auth / result work proved by
probe_auth.py: cases that harness does not cover (other mode and environment combinations,
error paths, cache locations, conflicting settings), run through probe_auth.py's machinery
(Go probe vs `examples/analyze`, same comparison).

usage: adversarial_revocation.py [--only a,b] [--list]   (env as probe_auth.py)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import probe_auth as P  # noqa: E402

o, c = P.ocsp_case, P.crl_case
OC = P.OC
CR = P.CR

CASES = [
    # SF_DISABLE_OCSP_CHECKS / ocspFailOpen / disableOCSPChecks combinations (OCSPEnabled)
    o('adv_ocsp_env_true_open_revoked', 'open', leaf='revoked', env={'SF_DISABLE_OCSP_CHECKS': 'true'}),
    o('adv_ocsp_env_true_closed_revoked', 'closed', leaf='revoked', env={'SF_DISABLE_OCSP_CHECKS': 'TRUE'}),
    o('adv_ocsp_env_garbage_revoked', 'env', leaf='revoked', env={'SF_DISABLE_OCSP_CHECKS': 'maybe'}),
    o('adv_ocsp_env_empty_revoked', 'env', leaf='revoked', env={'SF_DISABLE_OCSP_CHECKS': ''}),
    o('adv_ocsp_env_zero_revoked', 'env', leaf='revoked', env={'SF_DISABLE_OCSP_CHECKS': '0'}),
    o('adv_ocsp_env_F_inter_revoked', 'env', inter='revoked', env={'SF_DISABLE_OCSP_CHECKS': 'F'}),
    dict(name='adv_ocsp_dsn_disable_closed', dsn=OC + 'false&disableOCSPChecks=true', scenario=P.scen(), https='ocsp',
         ocsp=dict(leaf='revoked')),
    dict(name='adv_ocsp_dsn_disable_env_false', dsn=P.HTTPS + '&loginTimeout=10&disableOCSPChecks=true', scenario=P.scen(),
         https='ocsp', ocsp=dict(leaf='revoked', env={'SF_DISABLE_OCSP_CHECKS': 'false'})),
    dict(name='adv_ocsp_crl_conflict_env', dsn=CR + 'ENABLED', scenario=P.scen(), https='ocsp',
         ocsp=dict(crlleaf='good', crlinter='good', env={'SF_DISABLE_OCSP_CHECKS': 'false'})),
    dict(name='adv_ocsp_crl_conflict_closed', dsn=CR + 'ADVISORY&ocspFailOpen=false', scenario=P.scen(), https='ocsp',
         ocsp=dict(crlleaf='good', crlinter='good')),
    # SNOWFLAKE_MIN_TLS_VERSION on the OCSP transport
    o('adv_ocsp_min_tls_bad', 'open', env={'SNOWFLAKE_MIN_TLS_VERSION': ' TLSv1.1 '}),
    o('adv_ocsp_min_tls13', 'closed', env={'SNOWFLAKE_MIN_TLS_VERSION': 'TLSV1.3'}),
    # responder answers in the other mode than probe_auth covers
    o('adv_ocsp_closed_badsig', 'closed', leaf='badsig', log_set=True),
    o('adv_ocsp_closed_wrongserial', 'closed', leaf='wrongserial', log_set=True),
    o('adv_ocsp_closed_inter500', 'closed', inter='http500', log_set=True),
    o('adv_ocsp_closed_unauthorized', 'closed', leaf='unauthorized', log_set=True),
    o('adv_ocsp_open_inter_revoked', 'open', inter='revoked'),
    o('adv_ocsp_open_inter_future', 'open', inter='future', log_set=True),
    o('adv_ocsp_open_nonext', 'open', leaf='nonext', log_set=True),
    o('adv_ocsp_open_both_unknown', 'open', leaf='unknown', inter='unknown'),
    o('adv_ocsp_open_inter_badsig_leaf_revoked', 'open', leaf='revoked', inter='badsig', log_set=True),
    o('adv_ocsp_closed_inter_none', 'closed', inter='none'),
    # cache server modes in fail-closed mode, and its URL settings
    o('adv_ocsp_closed_cache_revoked', 'closed', cache='revoked'),
    o('adv_ocsp_closed_cache_garbage', 'closed', cache='garbage'),
    o('adv_ocsp_closed_cache_old', 'closed', cache='old'),
    o('adv_ocsp_closed_cache_short', 'closed', cache='short'),
    o('adv_ocsp_cache_url_upper', 'open', cache='good', env={'SF_OCSP_RESPONSE_CACHE_SERVER_URL': 'HTTP://$OCSP$/CACHE'}),
    o('adv_ocsp_cache_url_empty', 'open', env={'SF_OCSP_RESPONSE_CACHE_SERVER_URL': ''}, log_set=True),
    o('adv_ocsp_cache_url_bad', 'open', env={'SF_OCSP_RESPONSE_CACHE_SERVER_URL': 'http://[::1'}),
    o('adv_ocsp_cache_url_refused', 'open', env={'SF_OCSP_RESPONSE_CACHE_SERVER_URL': 'http://127.0.0.1:1/cache'}, log_set=True),
    o('adv_ocsp_cache_enabled_FALSE', 'open', cache='good', env={'SF_OCSP_RESPONSE_CACHE_SERVER_ENABLED': 'FALSE'}),
    o('adv_ocsp_cache_enabled_0', 'open', cache='good', env={'SF_OCSP_RESPONSE_CACHE_SERVER_ENABLED': '0'}),
    o('adv_ocsp_cache_enabled_TRUE', 'open', cache='good', env={'SF_OCSP_RESPONSE_CACHE_SERVER_ENABLED': 'True'}),
    # responder URL overrides
    o('adv_ocsp_test_url_bad_closed', 'closed', leaf='none', env={'SF_OCSP_TEST_RESPONDER_URL': 'http://[::1'}, log_set=True),
    o('adv_ocsp_test_url_refused_closed', 'closed', leaf='none', env={'SF_OCSP_TEST_RESPONDER_URL': 'http://127.0.0.1:1/x'}, log_set=True),
    o('adv_ocsp_test_url_refused_open', 'open', env={'SF_OCSP_TEST_RESPONDER_URL': 'http://127.0.0.1:1/x'}, log_set=True),
    o('adv_ocsp_test_no_url_open', 'open', env={'SF_OCSP_TEST_NO_OCSP_RESPONDER_URL': 'true'}),
    # cache file locations
    o('adv_ocsp_cache_dir_file', 'open', env={'SF_OCSP_RESPONSE_CACHE_DIR': '/etc/hostname'}),
    o('adv_ocsp_cache_dir_nested', 'open', env={'SF_OCSP_RESPONSE_CACHE_DIR': '$HOME$/ocspcache/sub'}),
    o('adv_ocsp_clearing_interval_bad', 'open', env={'SF_OCSP_RESPONSE_CACHE_CLEARING_INTERVAL_IN_SECONDS': 'x'}),
    # CRL: other verdicts in the other mode, cache and size settings
    c('adv_crl_advisory_garbage', 'ADVISORY', crlleaf='garbage', crlinter='good', log_set=True),
    c('adv_crl_advisory_badsig', 'ADVISORY', crlleaf='badsig', crlinter='good', log_set=True),
    c('adv_crl_advisory_expired', 'ADVISORY', crlleaf='good', crlinter='expired', log_set=True),
    c('adv_crl_enabled_revoked_inter', 'ENABLED', crlleaf='good', crlinter='revoked'),
    c('adv_crl_advisory_revoked_leaf', 'ADVISORY', crlleaf='revoked', crlinter='good'),
    c('adv_crl_advisory_idpother', 'ADVISORY', crlleaf='idpother', crlinter='good', log_set=True),
    c('adv_crl_both_caches_disabled', 'ENABLED', '&crlInMemoryCacheDisabled=true&crlOnDiskCacheDisabled=true', crlleaf='good', crlinter='good'),
    c('adv_crl_dir_file', 'ENABLED', crlleaf='good', crlinter='good', env={'SNOWFLAKE_CRL_ON_DISK_CACHE_DIR': '/etc/hostname/crls'}),
    c('adv_crl_dir_file_disk_off', 'ENABLED', '&crlOnDiskCacheDisabled=true', crlleaf='good', crlinter='good',
      env={'SNOWFLAKE_CRL_ON_DISK_CACHE_DIR': '/etc/hostname/crls'}),
    c('adv_crl_timeout', 'ENABLED', '&crlHttpClientTimeout=7', crlleaf='good', crlinter='good'),
    c('adv_crl_max_size_1_advisory', 'ADVISORY', '&crlDownloadMaxSize=1', crlleaf='good', crlinter='good', log_set=True),
    c('adv_crl_max_size_neg', 'ENABLED', '&crlDownloadMaxSize=-5', crlleaf='good', crlinter='good', log_set=True),
    c('adv_crl_lower_mode', 'enabled', crlleaf='revoked', crlinter='good'),
    c('adv_crl_bad_mode', 'SOMETIMES', crlleaf='good', crlinter='good'),
    c('adv_crl_disabled_mode', 'DISABLED', crlleaf='revoked', crlinter='good'),
    c('adv_crl_env_ocsp_off', 'ENABLED', crlleaf='revoked', crlinter='good', env={'SF_DISABLE_OCSP_CHECKS': 'true'}),
    c('adv_crl_short_no_dp', 'ENABLED', short=True),
    c('adv_crl_404_both_advisory', 'ADVISORY', crlleaf='http404', crlinter='http404', log_set=True),
    c('adv_crl_validity_env', 'ENABLED', crlleaf='good', crlinter='good', env={'SNOWFLAKE_CRL_CACHE_VALIDITY_TIME': '1h'}),
    c('adv_crl_allow_no_url_advisory', 'ADVISORY', '&crlAllowCertificatesWithoutCrlURL=true', crlleaf='revoked'),
    # OAuth client credentials, WIF, chunks: inputs probe_auth does not use
    dict(name='adv_occ_array_body', dsn=P.OCC, scenario=P.scen(posts={'/oauth/token': [{'body_text': '[1,2]'}]})),
    dict(name='adv_occ_expires_str', dsn=P.OCC, scenario=P.scen(posts={'/oauth/token': [{'body': {'access_token': 'AT', 'expires_in': '600'}}]})),
    dict(name='adv_occ_empty_token', dsn=P.OCC, scenario=P.scen(posts={'/oauth/token': [{'body': {'access_token': ''}}]})),
    dict(name='adv_wif_unknown_provider', dsn=P.WIF + '&workloadIdentityProvider=FOO', https='trusted', scenario=P.scen()),
    dict(name='adv_wif_oidc_tokenfile_missing', dsn=P.WIF + '&workloadIdentityProvider=OIDC&tokenFilePath=%2Fnonexistent%2Ftok', https='trusted', scenario=P.scen()),
    dict(name='adv_wif_oidc_ocsp', dsn=P.HTTPS + '&loginTimeout=10&ocspFailOpen=false&authenticator=WORKLOAD_IDENTITY&workloadIdentityProvider=OIDC&token=' + P.SUB_ISS,
         scenario=P.scen(), https='ocsp', ocsp=dict(leaf='revoked')),
    dict(name='adv_occ_crl', dsn=P.HTTPS + '&loginTimeout=10&certRevocationCheckMode=ENABLED&authenticator=OAUTH_CLIENT_CREDENTIALS&oauthClientId=cid&oauthClientSecret=s&oauthTokenRequestUrl=https%3A%2F%2Fidp.example.com%2Ftoken',
         scenario=P.scen(posts={'/token': [P.TOKEN_OK]}), https='ocsp', ocsp=dict(leaf='none', inter='none', crlleaf='revoked', crlinter='good')),
    dict(name='adv_chunk0_500_then_ok', dsn=P.CH_DSN, scenario=P.ch(data_0=[{'status': 500, 'body_text': 'x'}] + P.CH['gets']['/chunks/json/data_0'])),
    dict(name='adv_chunk1_cut', dsn=P.CH_DSN, scenario=P.ch(data_1=[{'body_text': '["A","B",null],["C","D",null]', 'cut': 3}] * 4)),
]


# Cases run twice in one HOME against the same endpoints (`twice`): the second run reads
# the OCSP response cache file, the CRL on-disk cache and the token caches the first wrote.
TWICE = [
    o('adv2_ocsp_open_twice', 'open'),
    o('adv2_ocsp_closed_twice', 'closed'),
    o('adv2_ocsp_closed_twice_revoked', 'closed', leaf='revoked'),
    o('adv2_ocsp_cache_server_twice', 'open', cache='good'),
    o('adv2_ocsp_unknown_twice', 'open', leaf='unknown'),
    o('adv2_ocsp_twice_server_off', 'open', env={'SF_OCSP_RESPONSE_CACHE_SERVER_ENABLED': 'false'}),
    c('adv2_crl_twice', 'ENABLED', crlleaf='good', crlinter='good'),
    c('adv2_crl_twice_memory_off', 'ENABLED', '&crlInMemoryCacheDisabled=true', crlleaf='good', crlinter='good'),
    c('adv2_crl_twice_disk_off', 'ENABLED', '&crlOnDiskCacheDisabled=true', crlleaf='good', crlinter='good'),
    c('adv2_crl_twice_revoked', 'ENABLED', crlleaf='revoked', crlinter='good'),
    c('adv2_crl_twice_idp', 'ADVISORY', crlleaf='idp', crlinter='good'),
    dict(name='adv2_occ_store_twice', dsn=P.OCC + '&clientStoreTemporaryCredential=true',
         scenario=P.scen(posts={'/oauth/token': [P.TOKEN_OK]})),
    dict(name='adv2_mfa_twice', dsn=P.MFA, scenario=P.scen(logins=[P.login_with(mfaToken='MFA-7')])),
]
for t in TWICE:
    t['twice'] = True
CASES += TWICE


class _Shim:
    """subprocess for probe_auth: runs the side (Go probe or examples/analyze) twice for
    `twice` cases and returns the second run."""
    Popen = P.subprocess.Popen
    TimeoutExpired = P.subprocess.TimeoutExpired
    PIPE = P.subprocess.PIPE
    twice = False

    @staticmethod
    def run(cmd, **kw):
        import subprocess
        if _Shim.twice and cmd and cmd[0] in (P.PROBE, P.RUST):
            subprocess.run(cmd, **kw)
        return subprocess.run(cmd, **kw)


_run_side = P.run_side


def _run_side_twice(case, side, port):
    _Shim.twice = bool(case.get('twice'))
    try:
        return _run_side(case, side, port)
    finally:
        _Shim.twice = False


if __name__ == '__main__':
    P.CASES[:] = CASES
    P.subprocess = _Shim
    P.run_side = _run_side_twice
    sys.exit(P.main())
