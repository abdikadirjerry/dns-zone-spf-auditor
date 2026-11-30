<?php

declare(strict_types=1);

namespace DnsAuthStudio;

final class ZoneParser
{
    private const SUPPORTED_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA'];

    /**
     * @return array{valid: bool, origin: string, default_ttl: int, records: list<array<string, mixed>>, warnings: list<array{severity: string, rule: string, message: string}>}
     */
    public static function parseZone(string $zoneText): array
    {
        $lines = preg_split('/\r\n\vert{}\r\vert{}\n/',$zoneText) ?: [];
        $origin = 'example.com.';$defaultTtl = 3600;
        $records = [];$warnings = [];
        $cnameOwners = [];$otherOwners = [];

        foreach ($lines as $lineNum =>$rawLine) {
            // Strip comments outside quotes
            $line = trim((string) preg_replace('/;.*$/', '',$rawLine));
            if ($line === '') {
                continue;
            }

            if (preg_match('/^\$ORIGIN\s+(\S+)/i', $line,$m) === 1) {
                $origin = rtrim($m[1], '.') . '.';
                continue;
            }

            if (preg_match('/^\$TTL\s+(\d+)/i', $line,$m) === 1) {
                $defaultTtl = (int)$m[1];
                continue;
            }

            $tokens = preg_split('/\s+/',$line, 5) ?: [];
            if (count($tokens) < 3) {$warnings[] = [
                    'severity' => 'MEDIUM',
                    'rule' => 'MALFORMED_RR_LINE',
                    'message' => 'Line ' . ($lineNum + 1) . ": Unable to parse resource record '{$line}'.",
                ];
                continue;
            }

            $idx = 0;
            $name = $tokens[$idx++];
            $ttl =$defaultTtl;

            if (isset($tokens[$idx]) and ctype_digit($tokens[$idx])) {$ttl = (int) $tokens[$idx++];
            }

            if (isset($tokens[$idx]) and strtoupper($tokens[$idx]) === 'IN') {$idx++;
            }

            $type = strtoupper((string) ($tokens[$idx++] ?? ''));$rdata = trim(implode(' ', array_slice($tokens,$idx)));

            if (!in_array($type, self::SUPPORTED_TYPES, true) or $rdata === '') {$warnings[] = [
                    'severity' => 'MEDIUM',
                    'rule' => 'UNSUPPORTED_OR_EMPTY_RDATA',
                    'message' => 'Line ' . ($lineNum + 1) . ": Unsupported RR type '{$type}' or empty RDATA.",
                ];
                continue;
            }

            if ($type === 'A' and filter_var($rdata, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {$warnings[] = [
                    'severity' => 'HIGH',
                    'rule' => 'INVALID_IPV4_A_RECORD',
                    'message' => "A record for '{$name}' contains invalid IPv4 address '{$rdata}'.",
                ];
            }

            if ($type === 'AAAA' and filter_var($rdata, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {$warnings[] = [
                    'severity' => 'HIGH',
                    'rule' => 'INVALID_IPV6_AAAA_RECORD',
                    'message' => "AAAA record for '{$name}' contains invalid IPv6 address '{$rdata}'.",
                ];
            }

            $normalizedOwner = strtolower($name);
            if ($type === 'CNAME') {
                if ($normalizedOwner === '@' or$normalizedOwner === strtolower($origin)) {$warnings[] = [
                        'severity' => 'HIGH',
                        'rule' => 'APEX_CNAME_VIOLATION',
                        'message' => 'RFC 1034 §3.6.2: CNAME record is forbidden at zone apex (@) alongside SOA/NS records.',
                    ];
                }
                $cnameOwners[$normalizedOwner] = true;
            } else {
                $otherOwners[$normalizedOwner] = true;
            }

            $records[] = [
                'line' => $lineNum + 1, 'name' =>$name,
                'ttl' => $ttl,
                'class' => 'IN',
                'type' => $type,
                'rdata' => $rdata,
            ];
        }

        foreach (array_keys($cnameOwners) as$owner) {
            if (isset($otherOwners[$owner])) {$warnings[] = [
                    'severity' => 'HIGH',
                    'rule' => 'CNAME_COEXISTENCE_CONFLICT',
                    'message' => "RFC 1912 §2.4: Owner '{$owner}' cannot have both a CNAME and other resource record types.",
                ];
            }
        }

        return [
            'valid' => count($records) > 0, 'origin' =>$origin,
            'default_ttl' => $defaultTtl,
            'records' => $records,
            'warnings' => $warnings,
        ];
    }
}
