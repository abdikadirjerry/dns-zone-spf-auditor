<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/autoload.php';

use DnsAuthStudio\ZoneParser;

$validZone = ZoneParser::parseZone("\$ORIGIN example.org.\n@ IN A 203.0.113.10\nwww IN CNAME edge.example.org.");
if (!$validZone['valid'] or count($validZone['warnings']) !== 0) {
    throw new RuntimeException('Expected valid zone with 0 warnings');
}

// Apex CNAME + coexistence violation check
$badZone = ZoneParser::parseZone("@ IN A 203.0.113.10\n@ IN CNAME target.example.org.");
if (count($badZone['warnings']) < 2) {
    throw new RuntimeException('Expected apex CNAME and CNAME coexistence warnings');
}

echo "[PASS] test_zone\n";
