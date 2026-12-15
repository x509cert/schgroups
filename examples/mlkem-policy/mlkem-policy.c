#include <windows.h>
#include <winternl.h>
#include <security.h>
#include <schannel.h>
#include <sal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

_Ret_notnull_ _Post_readable_size_(*count)
static PCWSTR const *GetGroupsFromConfig(_Out_ size_t *count)
{
    static PCWSTR const groups[] = {
        L"SecP384r1_MLKEM1024",
        L"X25519_MLKEM768",
        L"curve25519",
        L"MLKEM1024",
        L"ECDH_P384",
        L"ECDH_P256",
        L"ECDH_P521"
    };
    /* Both config lists use Schannel IDs, e.g. ECDH_P256 and ECDH_P384.
       PowerShell Get-TlsEccCurve returns NistP256 and NistP384 instead. */

    *count = _countof(groups);
    return groups;
}

_Ret_notnull_ _Post_readable_size_(*count)
static PCWSTR const *GetGroupsToDisableFromConfig(_Out_ size_t *count)
{
    static PCWSTR const groups[] = {
        L"curve25519",
        L"ECDH_P384",
        L"ECDH_P256",
        L"ECDH_P521"
    };

    *count = _countof(groups);
    return groups;
}

_Check_return_ _Success_(return != 0)
static int BuildPolicy(
    _In_reads_(groupCount) PCWSTR const *groups,
    _In_ size_t groupCount,
    _In_reads_(disableCount) PCWSTR const *groupsToDisable,
    _In_ size_t disableCount,
    _Out_writes_all_(SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS) CRYPTO_SETTINGS *disabled,
    _Out_writes_all_(SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS) WCHAR algorithmIds[][256],
    _Out_ TLS_PARAMETERS *policy)
{
    DWORD disabledCount = 0;
    size_t kept = 0;
    size_t j = 0;

    memset(disabled, 0, sizeof(*disabled) * SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS);
    memset(algorithmIds, 0, sizeof(*algorithmIds) * SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS);
    memset(policy, 0, sizeof(*policy));

    if (groupCount == 0) {
        fputs("error: the configured default group list is empty\n", stderr);
        return 0;
    }
    for (size_t i = 0; i < groupCount; ++i) {
        if (groups[i] == NULL || groups[i][0] == L'\0') {
            fputs("error: the default list contains an empty group name\n", stderr);
            return 0;
        }
    }
    for (size_t i = 0; i < disableCount; ++i) {
        if (groupsToDisable[i] == NULL || groupsToDisable[i][0] == L'\0') {
            fputs("error: the disable list contains an empty group name\n", stderr);
            return 0;
        }
        for (j = 0; j < groupCount; ++j) {
            if (_wcsicmp(groupsToDisable[i], groups[j]) == 0)
                break;
        }
        if (j == groupCount) {
            fprintf(stderr, "error: disabled group '%ls' is not in the default list\n",
                    groupsToDisable[i]);
            return 0;
        }
    }

    for (size_t i = 0; i < groupCount; ++i) {
        size_t length;
        size_t bytes;

        for (j = 0; j < disableCount; ++j) {
            if (_wcsicmp(groups[i], groupsToDisable[j]) == 0)
                break;
        }
        if (j == disableCount) {
            printf("keep     %ls\n", groups[i]);
            ++kept;
            continue;
        }

        if (disabledCount == SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS) {
            fputs("error: too many groups to disable in one Schannel policy\n", stderr);
            return 0;
        }
        length = wcsnlen_s(groups[i], _countof(algorithmIds[disabledCount]));
        if (length == _countof(algorithmIds[disabledCount])) {
            fprintf(stderr, "error: Schannel identifier for '%ls' is too long\n", groups[i]);
            return 0;
        }
        if (wcscpy_s(algorithmIds[disabledCount], _countof(algorithmIds[disabledCount]),
                     groups[i]) != 0) {
            fprintf(stderr, "error: could not copy the Schannel identifier for '%ls'\n", groups[i]);
            return 0;
        }

        bytes = length * sizeof(WCHAR);
        disabled[disabledCount].eAlgorithmUsage = TlsParametersCngAlgUsageKeyExchange;
        disabled[disabledCount].strCngAlgId.Buffer = algorithmIds[disabledCount];
        disabled[disabledCount].strCngAlgId.Length = (USHORT)bytes;
        disabled[disabledCount].strCngAlgId.MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
        ++disabledCount;
        printf("disable  %ls\n", groups[i]);
    }

    if (kept == 0) {
        fputs("error: the configuration disables every default group\n", stderr);
        return 0;
    }

    policy->grbitDisabledProtocols =
        SP_PROT_SSL2_SERVER | SP_PROT_SSL3_SERVER | SP_PROT_TLS1_0_SERVER |
        SP_PROT_TLS1_1_SERVER | SP_PROT_TLS1_2_SERVER;
    policy->cDisabledCrypto = disabledCount;
    policy->pDisabledCrypto = disabledCount != 0 ? disabled : NULL;
    return 1;
}

int main(void)
{
    CRYPTO_SETTINGS disabled[SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS];
    WCHAR algorithmIds[SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS][256];
    TLS_PARAMETERS policy;
    SCH_CREDENTIALS config = {0};
    PCWSTR const *groups;
    PCWSTR const *groupsToDisable;
    size_t groupCount;
    size_t disableCount;

    groups = GetGroupsFromConfig(&groupCount);
    groupsToDisable = GetGroupsToDisableFromConfig(&disableCount);
    puts("Mock configuration only; 'keep' does not enforce a negotiated group.");
    if (!BuildPolicy(groups, groupCount, groupsToDisable, disableCount,
                     disabled, algorithmIds, &policy))
        return EXIT_FAILURE;

    config.dwVersion = SCH_CREDENTIALS_VERSION;
    config.dwFlags = SCH_USE_STRONG_CRYPTO;
    config.cTlsParameters = 1;
    config.pTlsParameters = &policy;

    /* config, policy, disabled and algorithmIds must stay alive together until consumed. */
    printf("\nTLS 1.3 policy prepared: %lu disable entries.\n",
           (unsigned long)config.pTlsParameters->cDisabledCrypto);
    puts("No credentials acquired, connections opened or OS settings changed.");
    return EXIT_SUCCESS;
}
