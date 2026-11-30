<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/autoload.php';

use DnsAuthStudio\SpfDmarcAuditor;
use DnsAuthStudio\ViewShell;
use DnsAuthStudio\ViewSpfAndDmarc;
use DnsAuthStudio\ViewZoneTab;
use DnsAuthStudio\ZoneParser;

$uriPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

if ($uriPath === '/assets/dnsops.css') {
    header('Content-Type: text/css; charset=utf-8');
    readfile(__DIR__ . '/assets/dnsops.css');
    exit;
}

$defaultZone = "\$ORIGIN abdikadir.dev.\n\$TTL 3600\n@       IN  SOA ns1.abdikadir.dev. hostmaster.abdikadir.dev. 2026113001 7200 3600 1209600 300\n@       IN  A   198.51.100.42\n@       IN  AAAA 2001:db8:85a3::8a2e:370:7334\n@       1800 IN MX  10 mx1.protonmail.ch.\napi     300  IN A   198.51.100.88\nwww     3600 IN CNAME cname.vercel-dns.com.";
$defaultSpf = 'v=spf1 ip4:198.51.100.0/24 include:_spf.protonmail.ch include:_spf.google.com include:spf.protection.outlook.com -all';
$defaultDmarc = 'v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100; rua=mailto:dmarc@abdikadir.dev';

$tab = (string) ($_GET['tab'] ?? 'zone');
$zoneText = (string) ($_POST['zone_text'] ?? $defaultZone);
$spfInput = (string) ($_POST['spf_record'] ?? $defaultSpf);
$dmarcInput = (string) ($_POST['dmarc_record'] ?? $defaultDmarc);

$zone = ZoneParser::parseZone($zoneText);
$spf = SpfDmarcAuditor::auditSpf($spfInput);
$dmarc = SpfDmarcAuditor::auditDmarc($dmarcInput);

$jsonPayload = (string) json_encode([
    'dns_zone_audit' => $zone,
    'spf_lookup_audit' => $spf,
    'dmarc_policy_audit' => $dmarc,
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

if ($uriPath === '/api/dns-audit') {
    header('Content-Type: application/json; charset=utf-8');
    echo $jsonPayload;
    exit;
}

if ($tab === 'spf') {
    $body = ViewSpfAndDmarc::renderSpfTab($spfInput, $spf);
} elseif ($tab === 'dmarc') {
    $body = ViewSpfAndDmarc::renderDmarcTab($dmarcInput, $dmarc, $jsonPayload);
} else {
    $tab = 'zone';
    $body = ViewZoneTab::render($zoneText, $zone);
}

header('Content-Type: text/html; charset=utf-8');
echo ViewShell::render($tab, $zone, $spf, $dmarc, $body);
