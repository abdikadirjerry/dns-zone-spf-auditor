<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/autoload.php';

use DnsAuthStudio\SpfDmarcAuditor;

// 11 includes must breach RFC 7208 10-lookup limit
$overLimit = 'v=spf1 ' . implode(' ', array_map(static fn (int $i): string => "include:s{$i}.example.com", range(1, 11))) . ' -all';
$spfRes = SpfDmarcAuditor::auditSpf($overLimit);
if ($spfRes['lookup_count'] !== 11 or $spfRes['rfc7208_compliant'] !== false) {
    throw new RuntimeException('Expected 11 SPF includes to fail RFC 7208 10-lookup limit');
}

$dmarcRes = SpfDmarcAuditor::auditDmarc('v=DMARC1; p=reject; adkim=s; aspf=s; pct=100');
if (!$dmarcRes['valid'] or $dmarcRes['policy'] !== 'reject') {
    throw new RuntimeException('Expected strict DMARC reject policy');
}

echo "[PASS] test_spf_dmarc\n";
