<?php

declare(strict_types=1);

namespace DnsAuthStudio;

final class ViewZoneTab
{
    /**
     * @param array<string, mixed> $zone
     */
    public static function render(string $zoneText, array$zone): string
    {
        $warningsHtml = '';
        foreach ((array) ($zone['warnings'] ?? []) as $w) {$warningsHtml .= '<div class="warn-card">'
                . '<strong class="crimson">[' . ViewShell::esc((string) $w['severity']) . ' // ' . ViewShell::esc((string) $w['rule']) . ']</strong> '
                . ViewShell::esc((string) $w['message'])
                . '</div>';
        }
        if ($warningsHtml === '') {$warningsHtml = '<div class="pill pill-pass" style="margin-bottom:0.85rem;">Zero RFC 1035 / RFC 1912 zone record conflicts detected.</div>';
        }

        $rows = '';
        foreach ((array) ($zone['records'] ?? []) as $rr) {$rows .= '<tr>'
                . '<td>' . ViewShell::esc((string) $rr['name']) . '</td>'
                . '<td>' . (int) $rr['ttl'] . 's</td>'
                . '<td class="sky">' . ViewShell::esc((string) $rr['type']) . '</td>'
                . '<td>' . ViewShell::esc((string) $rr['rdata']) . '</td>'
                . '</tr>';
        }

        return '<div class="split-grid">
          <section class="card">
            <h2 style="font-size:1rem; margin-bottom:0.85rem;">BIND / RFC 1035 Zone File Input</h2>
            <form class="dns-form" method="POST" action="/?tab=zone">
              <label>
                Master Zone Definition ($ORIGIN,$TTL, Resource Records)
                <textarea name="zone_text" rows="11" required>' . ViewShell::esc($zoneText) . '</textarea>
              </label>
              <button type="submit" class="btn-sky">Parse &amp; Lint Zone Records</button>
            </form>
          </section>

          <section class="card">
            <h2 style="font-size:1rem; margin-bottom:0.85rem;">Compiled Resource Records &amp; RFC Audit</h2>
            ' . $warningsHtml . '
            <div style="overflow-x:auto;">
              <table class="dns-table">
                <thead>
                  <tr><th>Owner</th><th>TTL</th><th>Type</th><th>RDATA Target</th></tr>
                </thead>
                <tbody>' . $rows . '</tbody>
              </table>
            </div>
          </section>
        </div>';
    }
}
