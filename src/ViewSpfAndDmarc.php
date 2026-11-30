<?php

declare(strict_types=1);

namespace DnsAuthStudio;

final class ViewSpfAndDmarc
{
    /**
     * @param array<string, mixed> $spf
     */
    public static function renderSpfTab(string $spfInput, array $spf): string
    {
        if (!($spf['valid'] ?? false)) {
            $resultHtml = '<div class="pill pill-fail">' . ViewShell::esc((string) ($spf['error'] ?? 'Invalid SPF')) . '</div>';
        } else {
            $rows = '';
            foreach ((array) $spf['mechanisms'] as $m) {
                $badge = $m['consumes_lookup']
                    ? '<span class="pill pill-lookup">+1 DNS LOOKUP</span>'
                    : '<span class="pill pill-pass">0 LOOKUPS (IP/LOCAL)</span>';
                $rows .= '<tr>'
                    . '<td class="sky">' . ViewShell::esc((string) $m['raw']) . '</td>'
                    . '<td>' . ViewShell::esc((string) $m['mechanism']) . '</td>'
                    . '<td>' . $badge . '</td>'
                    . '</tr>';
            }

            $statusBanner = $spf['rfc7208_compliant']
                ? '<div class="pill pill-pass" style="margin-bottom:0.85rem;">RFC 7208 COMPLIANT (' . (int) $spf['lookup_count'] . '/10 lookups used, ' . ViewShell::esc((string) $spf['all_qualifier']) . ')</div>'
                : '<div class="pill pill-fail" style="margin-bottom:0.85rem;">RFC 7208 PERMERROR RISK (' . (int) $spf['lookup_count'] . '/10 lookups, ' . ViewShell::esc((string) $spf['all_qualifier']) . ')</div>';

            $resultHtml = $statusBanner
                . '<div style="overflow-x:auto;"><table class="dns-table"><thead><tr><th>Mechanism Token</th><th>Directive</th><th>DNS Lookup Cost</th></tr></thead><tbody>'
                . $rows
                . '</tbody></table></div>';
        }

        return '<div class="split-grid">
          <section class="card">
            <h2 style="font-size:1rem; margin-bottom:0.85rem;">Audit SPF TXT Record</h2>
            <form class="dns-form" method="POST" action="/?tab=spf">
              <label>
                Domain TXT SPF Policy String
                <input type="text" name="spf_record" value="' . ViewShell::esc($spfInput) . '" required />
              </label>
              <button type="submit" class="btn-sky">Calculate RFC 7208 Lookup Budget</button>
            </form>
            <div style="margin-top:0.95rem; font-size:0.78rem; color:#93b0d4;">
              RFC 7208 §4.6.4 limits SPF evaluation to at most <strong>10 DNS-querying mechanisms</strong> (<code>include</code>, <code>a</code>, <code>mx</code>, <code>ptr</code>, <code>exists</code>, <code>redirect</code>) before receivers return <code>PermError</code>.
            </div>
          </section>

          <section class="card">
            <h2 style="font-size:1rem; margin-bottom:0.85rem;">Recursive DNS Lookup Breakdown</h2>
            ' . $resultHtml . '
          </section>
        </div>';
    }

    /**
     * @param array<string, mixed> $dmarc
     */
    public static function renderDmarcTab(string $dmarcInput, array $dmarc, string $jsonPayload): string
    {
        if (!($dmarc['valid'] ?? false)) {
            $dmarcHtml = '<div class="pill pill-fail">' . ViewShell::esc((string) ($dmarc['error'] ?? 'Invalid DMARC')) . '</div>';
        } else {
            $dmarcHtml = '<table class="dns-table"><tbody>
              <tr><td>Enforcement Policy (p=)</td><td class="sky">' . ViewShell::esc((string) $dmarc['policy']) . '</td></tr>
              <tr><td>Applied Percentage (pct=)</td><td class="tangerine">' . (int) $dmarc['pct'] . '%</td></tr>
              <tr><td>DKIM Alignment (adkim=)</td><td class="seafoam">' . ViewShell::esc((string) $dmarc['dkim_alignment']) . '</td></tr>
              <tr><td>SPF Alignment (aspf=)</td><td class="seafoam">' . ViewShell::esc((string) $dmarc['spf_alignment']) . '</td></tr>
              <tr><td>Aggregate Reports (rua=)</td><td>' . ViewShell::esc((string) ($dmarc['tags']['rua'] ?? 'None configured')) . '</td></tr>
            </tbody></table>';
        }

        return '<div style="display:flex; flex-direction:column; gap:1.25rem;">
          <div class="split-grid">
            <section class="card">
              <h2 style="font-size:1rem; margin-bottom:0.85rem;">Evaluate _dmarc TXT Record</h2>
              <form class="dns-form" method="POST" action="/?tab=dmarc">
                <label>
                  _dmarc.domain TXT Policy Value
                  <input type="text" name="dmarc_record" value="' . ViewShell::esc($dmarcInput) . '" required />
                </label>
                <button type="submit" class="btn-sky">Audit DMARC Alignment</button>
              </form>
            </section>

            <section class="card">
              <h2 style="font-size:1rem; margin-bottom:0.85rem;">DMARC Enforcement &amp; Alignment Matrix</h2>
              ' . $dmarcHtml . '
            </section>
          </div>

          <section class="card">
            <h2 style="font-size:1rem; margin-bottom:0.75rem;">Stateless JSON Audit Payload (/api/dns-audit)</h2>
            <pre style="background:#040912; color:#38bdf8; padding:1rem; border-radius:8px; overflow-x:auto; font-size:0.8rem;">' . ViewShell::esc($jsonPayload) . '</pre>
          </section>
        </div>';
    }
}
