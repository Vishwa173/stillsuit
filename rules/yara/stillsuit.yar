// YARA rules for package files (guide §22). Run over files added or changed in the new version,
// including binaries; a changed file counts only if a rule matches it more often than before.
// Metadata: severity (high|medium|low), category, attack (MITRE ATT&CK).

rule shai_hulud_indicators
{
    meta:
        severity = "high"
        category = "worm"
        attack = "T1195.001"
        description = "two or more Shai-Hulud worm artefacts (2025-26 npm worm family)"
    strings:
        $a = "Shai-Hulud" nocase
        $b = "setup_bun.js"
        $c = "bun_environment.js"
        $d = "trufflehog" nocase
        $e = "shai-hulud-workflow.yml"
        $f = "truffleSecrets.json"
        $g = "SHA1HULUD"
        $h = "Sha1-Hulud" nocase
    condition:
        2 of them
}

rule exfil_endpoint
{
    meta:
        severity = "medium"
        category = "exfiltration"
        attack = "T1567"
        description = "a paste, webhook or interaction-capture service often used for exfiltration"
    strings:
        $a = "webhook.site" nocase
        $b = "discord.com/api/webhooks" nocase
        $c = "discordapp.com/api/webhooks" nocase
        $d = "api.telegram.org/bot" nocase
        $e = ".pipedream.net" nocase
        $f = ".oast." nocase
        $g = "interact.sh" nocase
        $h = "burpcollaborator.net" nocase
        $i = ".ngrok" nocase
        $j = "pastebin.com/raw" nocase
    condition:
        any of them
}

rule cloud_metadata_access
{
    meta:
        severity = "medium"
        category = "credential-access"
        attack = "T1552.005"
        description = "talks to a cloud instance-metadata endpoint (temporary cloud credentials)"
    strings:
        $a = "169.254.169.254"
        $b = "metadata.google.internal"
        $c = "/latest/meta-data/iam" nocase
        $d = "169.254.170.2"
    condition:
        any of them
}

rule embedded_executable_base64
{
    meta:
        severity = "high"
        category = "obfuscation"
        attack = "T1027.009"
        description = "a text file carries a base64-encoded ELF or Windows executable"
    strings:
        $elf64 = "f0VMRgIB"
        $elf32 = "f0VMRgEB"
        $pe = "TVqQAAMAAAAEAAAA"
    condition:
        not (uint32(0) == 0x464c457f or uint16(0) == 0x5a4d) and any of them
}

rule crypto_miner
{
    meta:
        severity = "high"
        category = "impact"
        attack = "T1496"
        description = "crypto-miner strings (the Ultralytics 8.3.41 hijack shipped XMRig)"
    strings:
        $a = "stratum+tcp://" nocase
        $b = "stratum+ssl://" nocase
        $c = "xmrig" nocase
        $d = "--donate-level"
        $e = "randomx" nocase
    condition:
        $a or $b or 2 of ($c, $d, $e)
}

rule ci_token_harvest
{
    meta:
        severity = "medium"
        category = "credential-access"
        attack = "T1552.001"
        description = "names several CI/cloud secrets at once (token harvesting)"
    strings:
        $a = "NPM_TOKEN"
        $b = "GITHUB_TOKEN"
        $c = "AWS_SECRET_ACCESS_KEY"
        $d = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
        $e = "AZURE_CLIENT_SECRET"
        $f = "GOOGLE_APPLICATION_CREDENTIALS"
        $g = "PYPI_TOKEN"
    condition:
        3 of them
}
