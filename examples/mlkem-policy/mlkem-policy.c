#include <windows.h>
#include <winternl.h>
#include <security.h>
#include <schannel.h>
#include <sal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>


/* 
  Mimics a config file with a list of OS groups. 
  Both config lists use Schannel IDs, e.g. ECDH_P256 and ECDH_P384.
  PowerShell Get-TlsEccCurve returns NistP256 and NistP384 instead.
  In production, enumerate the host OS list so OS/GPO changes cannot drift
  from the generated Schannel blocklist, and enforce the allow list
  post-handshake because Schannel only documents ECDH_P256/P384/P521 in CRYPTO_SETTINGS. 
*/

_Ret_notnull_ _Post_readable_size_(*count)
static PCWSTR const *GetGroupsFromConfig(_Out_ size_t *count) {
    static PCWSTR const groups[] = {
        L"SecP384r1_MLKEM1024",
        L"X25519_MLKEM768",
        L"curve25519",
        L"MLKEM1024",
        L"ECDH_P384",
        L"ECDH_P256",
        L"ECDH_P521"
    };

    if (count == NULL)
        abort();

    *count = _countof(groups);
    return groups;
}

/* 
  This could be a setting like:
  AllowedGroups: SecP384r1_MLKEM1024, X25519_MLKEM768, MLKEM1024, SecP256r1_MLKEM768
*/
_Ret_notnull_ _Post_readable_size_(*count)
static PCWSTR const *GetAllowedGroupsFromConfig(_Out_ size_t *count) {
    static PCWSTR const groups[] = {
        L"SecP384r1_MLKEM1024",
        L"X25519_MLKEM768",
        L"MLKEM1024",
        L"SecP256r1_MLKEM768" 
    };

    if (count == NULL)
        abort();

    *count = _countof(groups);
    return groups;
}

_Check_return_ _Success_(return != 0)
static int FindGroup(
    _In_z_ PCWSTR name,
    _In_reads_(count) PCWSTR const *groups,
    _In_ size_t count,
    _Out_ int *found) {

    *found = 0;
    for (size_t i = 0; i < count; ++i) {
        const int result = CompareStringOrdinal(name, -1, groups[i], -1, TRUE);
        if (result == 0) {
            const DWORD error = GetLastError();
            fprintf(stderr, "error: CompareStringOrdinal failed (Windows error %lu)\n", error);
            return 0;
        }
        if (result == CSTR_EQUAL) {
            *found = 1;
            break;
        }
    }
    return 1;
}

_Check_return_ _Success_(return != 0)
static int BuildPolicy(
    _In_reads_(groupCount) PCWSTR const *groups,
    _In_ size_t groupCount,
    _In_reads_(allowedCount) PCWSTR const *allowedGroups,
    _In_ size_t allowedCount,
    _Out_writes_all_(SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS) CRYPTO_SETTINGS *disabled,
    _Out_writes_all_(SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS) WCHAR algorithmIds[][256],
    _Out_ TLS_PARAMETERS *policy) {

    DWORD disabledCount = 0;
    size_t kept = 0;

    memset(disabled, 0, sizeof(*disabled) * SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS);
    memset(algorithmIds, 0, sizeof(*algorithmIds) * SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS);
    memset(policy, 0, sizeof(*policy));

    if (groupCount == 0) {
        fputs("error: the configured default group list is empty\n", stderr);
        return 0;
    }
    if (allowedCount == 0) {
        fputs("error: the allowed group list is empty\n", stderr);
        return 0;
    }
    for (size_t i = 0; i < groupCount; ++i) {
        if (groups[i] == NULL || groups[i][0] == L'\0') {
            fputs("error: the default list contains an empty group name\n", stderr);
            return 0;
        }
    }
    for (size_t i = 0; i < allowedCount; ++i) {
        if (allowedGroups[i] == NULL || allowedGroups[i][0] == L'\0') {
            fputs("error: the allowed list contains an empty group name\n", stderr);
            return 0;
        }
    }

    for (size_t i = 0; i < groupCount; ++i) {
        int duplicate = 0;
        int allowed = 0;

        if (!FindGroup(groups[i], groups, i, &duplicate))
            goto fail;
        if (duplicate)
            continue;

        if (!FindGroup(groups[i], allowedGroups, allowedCount, &allowed))
            goto fail;
        if (allowed) {
            ++kept;
            continue;
        }

        if (disabledCount == SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS) {
            fputs("error: too many groups to disable in one Schannel policy\n", stderr);
            goto fail;
        }
        const size_t length = wcsnlen_s(groups[i], _countof(algorithmIds[disabledCount]));
        if (length == _countof(algorithmIds[disabledCount])) {
            fprintf(stderr, "error: Schannel identifier for '%ls' is too long\n", groups[i]);
            goto fail;
        }
        if (wcscpy_s(algorithmIds[disabledCount], _countof(algorithmIds[disabledCount]),
                     groups[i]) != 0) {
            fprintf(stderr, "error: could not copy the Schannel identifier for '%ls'\n", groups[i]);
            goto fail;
        }

        const size_t bytes = length * sizeof(WCHAR);
        disabled[disabledCount].eAlgorithmUsage = TlsParametersCngAlgUsageKeyExchange;
        disabled[disabledCount].strCngAlgId.Buffer = algorithmIds[disabledCount];
        disabled[disabledCount].strCngAlgId.Length = (USHORT)bytes;
        disabled[disabledCount].strCngAlgId.MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
        ++disabledCount;
    }

    if (kept == 0) {
        fputs("error: none of the allowed groups are in the default list\n", stderr);
        goto fail;
    }

    policy->grbitDisabledProtocols =
        SP_PROT_SSL2_SERVER | SP_PROT_SSL3_SERVER | SP_PROT_TLS1_0_SERVER |
        SP_PROT_TLS1_1_SERVER | SP_PROT_TLS1_2_SERVER;
    policy->cDisabledCrypto = disabledCount;
    policy->pDisabledCrypto = disabledCount != 0 ? disabled : NULL;

    for (size_t i = 0; i < groupCount; ++i) {
        int duplicate = 0;
        int allowed = 0;

        if (!FindGroup(groups[i], groups, i, &duplicate))
            goto fail;
        if (duplicate)
            continue;

        if (!FindGroup(groups[i], allowedGroups, allowedCount, &allowed))
            goto fail;
        printf("%s  %ls\n", allowed ? "allow  " : "disable", groups[i]);
    }
    for (size_t i = 0; i < allowedCount; ++i) {
        int duplicate = 0;
        int present = 0;

        if (!FindGroup(allowedGroups[i], allowedGroups, i, &duplicate))
            goto fail;
        if (duplicate)
            continue;

        if (!FindGroup(allowedGroups[i], groups, groupCount, &present))
            goto fail;
        if (!present) {
            printf("absent   %ls (allowed, not in default list)\n", allowedGroups[i]);
        }
    }
    return 1;

fail:
    memset(disabled, 0, sizeof(*disabled) * SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS);
    memset(algorithmIds, 0, sizeof(*algorithmIds) * SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS);
    memset(policy, 0, sizeof(*policy));
    return 0;
}

int main(void) {
    CRYPTO_SETTINGS disabled[SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS] = {0};
    WCHAR algorithmIds[SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS][256] = {0};
    TLS_PARAMETERS policy = {0};
    SCH_CREDENTIALS config = {0};
    size_t groupCount = 0;
    size_t allowedCount = 0;

    PCWSTR const* groups = GetGroupsFromConfig(&groupCount);
    PCWSTR const* allowedGroups = GetAllowedGroupsFromConfig(&allowedCount);
    puts("Mock configuration only; Schannel uses a disable list, so verify the negotiated group post-handshake.");
    if (!BuildPolicy(groups, groupCount, allowedGroups, allowedCount,
                     disabled, algorithmIds, &policy))
        return EXIT_FAILURE;

    config.dwVersion = SCH_CREDENTIALS_VERSION;
    config.dwFlags = SCH_USE_STRONG_CRYPTO;
    config.cTlsParameters = 1;
    config.pTlsParameters = &policy;

    /* config, policy, disabled and algorithmIds must stay alive together until consumed. */
    printf("\nTLS 1.3 policy prepared: %lu disable entries.\n",
           (unsigned long)config.pTlsParameters->cDisabledCrypto);

    /*
     * Next steps in a Schannel server (illustrative only; link Secur32.lib):
     * serverCert is a PCCERT_CONTEXT with an accessible private key.
     *
     * CredHandle credential = {0};
     * CtxtHandle context = {0};
     * TimeStamp expiry = {0};
     * ULONG attributes = 0;
     *
     * SecInvalidateHandle(&credential);
     * config.cCreds = 1;
     * config.paCred = &serverCert;
     * SECURITY_STATUS status = AcquireCredentialsHandleW(
     *     NULL, UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &config,
     *     NULL, NULL, &credential, &expiry);
     * if (status != SEC_E_OK) {
     *     fprintf(stderr, "AcquireCredentialsHandleW: 0x%08lX\n", (ULONG)status);
     *     return EXIT_FAILURE;
     * }
     *
     * // First call for one connection. Prepare two SecBufferDesc values:
     * // input: ClientHello bytes (SECBUFFER_TOKEN) and SECBUFFER_EMPTY;
     * // output: empty SECBUFFER_TOKEN and SECBUFFER_ALERT buffers.
     * SecInvalidateHandle(&context);
     * status = AcceptSecurityContext(
     *     &credential, NULL, &input,
     *     ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY | ASC_REQ_ALLOCATE_MEMORY |
     *     ASC_REQ_EXTENDED_ERROR | ASC_REQ_REPLAY_DETECT | ASC_REQ_SEQUENCE_DETECT,
     *     0, &context, &output, &attributes, NULL);
     *
     * // Send each non-empty output SECBUFFER_TOKEN exactly once, even on
     * // SEC_E_OK or failure. SECBUFFER_ALERT describes an alert; it may not
     * // be a TLS record. Do not send it raw or repeat an alert in the token.
     * // Free all Schannel-allocated output buffers with FreeContextBuffer.
     * //
     * // On SEC_E_INCOMPLETE_MESSAGE, append more input and retry.
     * // On SEC_I_CONTINUE_NEEDED or SEC_E_OK, check for SECBUFFER_EXTRA.
     * // If present, keep the last cbBuffer bytes of input. Before reading
     * // more, pass them to AcceptSecurityContext with &context if continuing,
     * // or to DecryptMessage only after both checks below pass.
     * //
     * // After the final SEC_E_OK, before processing any buffered or new
     * // application data, check the returned flags, not just the request:
     * //   const ULONG required = ASC_RET_CONFIDENTIALITY | ASC_RET_STREAM;
     * // Reject if (attributes & required) != required.
     * //
     * // Verify on each target Windows build that dwKeyType reports the
     * // negotiated TLS NamedGroup. Reject unverified builds or mappings.
     * //   SecPkgContext_CipherInfo cipherInfo = {0};
     * //   cipherInfo.dwVersion = SECPKGCONTEXT_CIPHERINFO_V1;
     * //   status = QueryContextAttributesW(
     * //       &context, SECPKG_ATTR_CIPHER_INFO, &cipherInfo);
     * // Reject if status != SEC_E_OK or cipherInfo.dwKeyType is missing
     * // (zero), unknown, unverified, or not in the allowed TLS group IDs.
     * // On rejection, attempt a fatal alert (SCHANNEL_ALERT_TOKEN +
     * // ApplyControlToken), then always delete the context and close the
     * // connection, even if sending the alert fails.
     * //
     * // If SecIsValidHandle(&context), call DeleteSecurityContext(&context) on
     * // every exit path. Call FreeCredentialsHandle(&credential) after all
     * // connections have finished.
     */
    return EXIT_SUCCESS;
}
