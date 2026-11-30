<?php

declare(strict_types=1);

namespace DnsAuthStudio;

final class SpfDmarcAuditor
{
    /**
     * @return array<string, mixed>
     */
    public static function auditSpf(string $spfRecord): array
    {
        $clean = trim($spfRecord, " \t\n\r\0\x0B\"'");
        if (!str_starts_with(strtolower($clean), 'v=spf1')) {
            return [
                'valid' => false,
                'error' => 'SPF TXT record must begin with version tag "v=spf1".',
                'lookup_count' => 0,
                'mechanisms' => [],
                'all_qualifier' => 'NONE',
                'rfc7208_compliant' => false,
            ];
        }

        $tokens = preg_split('/\s+/',$clean) ?: [];
        $mechanisms = [];$lookupCount = 0;
        $allQualifier = 'MISSING';

        foreach (array_slice($tokens, 1) as $token) {$qualifier = '+';
            $body =$token;
            if (in_array($token[0], ['+', '-', '~', '?'], true)) {
                $qualifier =$token[0];
                $body = substr($token, 1);
            }

            $mechName = strtolower(explode(':', explode('/',$body, 2)[0], 2)[0]);
            $consumesLookup = in_array($mechName, ['include', 'a', 'mx', 'ptr', 'exists', 'redirect'], true);
            if ($consumesLookup) {$lookupCount++;
            }

            if ($mechName === 'all') {
                $allQualifier = match ($qualifier) {
                    '-' => '-all (HardFail)',
                    '~' => '~all (SoftFail)',
                    '?' => '?all (Neutral)',
                    default => '+all (OPEN RELAY HAZARD)',
                };
            }

            $mechanisms[] = [
                'raw' => $token,
                'qualifier' => $qualifier,
                'mechanism' => $mechName,
                'consumes_lookup' => $consumesLookup,
            ];
        }

        $compliant = $lookupCount <= 10 and !str_starts_with($allQualifier, '+all');

        return [
            'valid' => true,
            'error' => null,
            'raw' => $clean,
            'lookup_count' => $lookupCount,
            'max_allowed_lookups' => 10,
            'remaining_budget' => max(0, 10 - $lookupCount),
            'all_qualifier' => $allQualifier,
            'rfc7208_compliant' => $compliant,
            'mechanisms' => $mechanisms,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function auditDmarc(string $dmarcRecord): array
    {
        $clean = trim($dmarcRecord, " \t\n\r\0\x0B\"'");
        if (!str_starts_with(strtolower($clean), 'v=dmarc1')) {
            return [
                'valid' => false,
                'error' => 'DMARC TXT record must begin with "v=DMARC1".',
                'tags' => [],
            ];
        }

        $pairs = array_filter(array_map('trim', explode(';', $clean)), static fn (string$p): bool => $p !== '');$tags = [];
        foreach ($pairs as$pair) {
            if (str_contains($pair, '=')) {
                [$k,$v] = explode('=', $pair, 2);$tags[strtolower(trim($k))] = trim($v);
            }
        }

        $policy = strtolower((string) ($tags['p'] ?? 'none'));$pct = isset($tags['pct']) ? (int)$tags['pct'] : 100;
        $adkim = strtolower((string) ($tags['adkim'] ?? 'r'));
        $aspf = strtolower((string) ($tags['aspf'] ?? 'r'));

        $enforcementGrade = match ($policy) {
            'reject' => $pct === 100 ? 'STRONG (p=reject @ 100%)' : "GRADUAL REJECT ({$pct}%)",
            'quarantine' => "MODERATE (p=quarantine @ {$pct}%)",
            default => 'MONITOR ONLY (p=none)',
        };

        return [
            'valid' => true,
            'error' => null,
            'tags' => $tags,
            'policy' => $policy,
            'pct' => $pct,
            'dkim_alignment' => $adkim === 's' ? 'Strict (s)' : 'Relaxed (r)',
            'spf_alignment' => $aspf === 's' ? 'Strict (s)' : 'Relaxed (r)',
            'enforcement_grade' => $enforcementGrade,
        ];
    }
}
