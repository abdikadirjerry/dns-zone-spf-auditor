<?php

declare(strict_types=1);

namespace DnsAuthStudio;

final class ViewShell
{
    public static function esc(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /**
     * @param array<string, mixed> $zone
     * @param array<string, mixed> $spf
     * @param array<string, mixed> $dmarc
     */
    public static function render(string $activeTab, array $zone, array$spf, array $dmarc, string$innerHtml): string
    {
        $tabs = [ 'zone' => 'DNS Zone File Linter', 'spf' => 'SPF 10-Lookup Budget Auditor', 'dmarc' => 'DMARC Policy & JSON API', ];$nav = '';
        foreach ($tabs as$slug => $label) {$cls = $slug ===$activeTab ? 'active' : '';
            $nav .= '<a href="/?tab=' . $slug . '" class="' . $cls . '">' . self::esc($label) . '</a>';
        }

        $rrCount = count((array) ($zone['records'] ?? []));
        $zoneWarnCount = count((array) ($zone['warnings'] ?? []));
        $lookups = (int) ($spf['lookup_count'] ?? 0);
        $spfOk = (bool) ($spf['rfc7208_compliant'] ?? false);
        $dmarcGrade = (string) ($dmarc['enforcement_grade'] ?? 'INVALID');

        return '<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ZoneGuard // Stateless PHP 8 DNS Zone &amp; SPF/DMARC Auditor</title>
  <link rel="stylesheet" href="/assets/dnsops.css" />
</head>
<body>
  <header class="topbar">
    <div class="brand">ZONE<span>GUARD</span> // RFC 1035 DNS ZONE &amp; SPF/DMARC AUDITOR</div>
    <nav class="nav-tabs">' . $nav . '</nav>
  </header>
  <main class="container">
    <section class="kpi-grid">
      <div class="card">
        <div class="kpi-label">Parsed Zone Records</div>
        <div class="kpi-val sky">' . $rrCount . ' RRs <span style="font-size:0.8rem; color:#93b0d4;">(' . self::esc((string) ($zone['origin'] ?? '')) . ')</span></div>
      </div>
      <div class="card">
        <div class="kpi-label">RFC 1035 / 1912 Lint Warnings</div>
        <div class="kpi-val ' . ($zoneWarnCount === 0 ? 'seafoam' : 'crimson') . '">' . $zoneWarnCount . ' issues</div>
      </div>
      <div class="card">
        <div class="kpi-label">SPF Recursive DNS Lookups</div>
        <div class="kpi-val ' . ($spfOk ? 'tangerine' : 'crimson') . '">' . $lookups . ' / 10 max</div>
      </div>
      <div class="card">
        <div class="kpi-label">DMARC Enforcement Posture</div>
        <div class="kpi-val seafoam" style="font-size:1.02rem; margin-top:0.45rem;">' . self::esc($dmarcGrade) . '</div>
      </div>
    </section>
    ' . $innerHtml . '
  </main>
</body>
</html>';
    }
}
