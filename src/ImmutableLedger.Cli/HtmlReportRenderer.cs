using System.Globalization;
using System.Net;
using System.Text;

namespace ImmutableLedger.Cli;

/// <summary>
/// Renders a self-contained, zero-dependency offline HTML audit report from a <see cref="CliVerificationReport"/>.
/// All dynamic values are strictly HTML-encoded to prevent injection from untrusted ledger payloads or metadata.
/// </summary>
internal static class HtmlReportRenderer
{
    public static string Render(
        CliVerificationReport report,
        IReadOnlyDictionary<string, IReadOnlyList<LedgerEntry>> entriesByStream,
        IReadOnlyDictionary<string, LedgerStreamFactState> factStatesByStream)
    {
        var totalIssues = report.ParseErrors.Count +
            report.Streams.Sum(s => s.ChainIssues.Count + s.SignatureIssues.Count);
        var generatedUtc = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

        var sb = new StringBuilder(8192);
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("  <meta charset=\"utf-8\" />");
        sb.AppendLine("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />");
        sb.AppendLine($"  <title>ImmutableLedger Verification Report — {(report.IsValid ? "PASS" : "FAIL")}</title>");
        sb.AppendLine("  <style>");
        sb.AppendLine("    :root { --bg:#f8fafc; --surface:#ffffff; --ink:#0f172a; --muted:#475569; --border:#e2e8f0; --pass-fg:#166534; --pass-bg:#dcfce7; --fail-fg:#991b1b; --fail-bg:#fee2e2; --warn-fg:#92400e; --warn-bg:#fef3c7; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; --sans:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif; }");
        sb.AppendLine("    * { box-sizing:border-box; }");
        sb.AppendLine("    body { margin:0; padding:32px 20px; background:var(--bg); color:var(--ink); font-family:var(--sans); line-height:1.5; font-size:14px; }");
        sb.AppendLine("    .container { max-width:1120px; margin:0 auto; }");
        sb.AppendLine("    .header { background:var(--surface); border:1px solid var(--border); border-radius:8px; padding:24px; margin-bottom:20px; }");
        sb.AppendLine("    .header-top { display:flex; align-items:center; justify-content:space-between; gap:16px; flex-wrap:wrap; margin-bottom:12px; }");
        sb.AppendLine("    h1 { margin:0; font-size:20px; font-weight:600; letter-spacing:-0.01em; }");
        sb.AppendLine("    .badge { display:inline-block; padding:4px 10px; border-radius:4px; font-size:12px; font-weight:700; letter-spacing:0.04em; text-transform:uppercase; }");
        sb.AppendLine("    .badge-pass { background:var(--pass-bg); color:var(--pass-fg); }");
        sb.AppendLine("    .badge-fail { background:var(--fail-bg); color:var(--fail-fg); }");
        sb.AppendLine("    .badge-warn { background:var(--warn-bg); color:var(--warn-fg); }");
        sb.AppendLine("    .badge-neutral { background:#f1f5f9; color:#334155; }");
        sb.AppendLine("    .meta { color:var(--muted); font-size:13px; margin:4px 0; word-break:break-all; }");
        sb.AppendLine("    .meta code { font-family:var(--mono); color:var(--ink); }");
        sb.AppendLine("    .summary-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-top:16px; padding-top:16px; border-top:1px solid var(--border); }");
        sb.AppendLine("    .summary-item { display:flex; flex-direction:column; }");
        sb.AppendLine("    .summary-label { font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:0.03em; }");
        sb.AppendLine("    .summary-value { font-size:20px; font-weight:600; font-family:var(--mono); }");
        sb.AppendLine("    .section { background:var(--surface); border:1px solid var(--border); border-radius:8px; margin-bottom:20px; overflow:hidden; }");
        sb.AppendLine("    .section-header { padding:16px 20px; border-bottom:1px solid var(--border); display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; background:#fcfcfd; }");
        sb.AppendLine("    .stream-title { font-family:var(--mono); font-weight:600; font-size:14px; }");
        sb.AppendLine("    .head-hash { font-family:var(--mono); font-size:12px; color:var(--muted); word-break:break-all; }");
        sb.AppendLine("    .table-wrap { overflow-x:auto; }");
        sb.AppendLine("    table { width:100%; border-collapse:collapse; font-size:13px; }");
        sb.AppendLine("    th, td { text-align:left; padding:10px 14px; border-bottom:1px solid var(--border); vertical-align:top; }");
        sb.AppendLine("    th { background:#f8fafc; color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:0.03em; white-space:nowrap; }");
        sb.AppendLine("    tr:last-child td { border-bottom:none; }");
        sb.AppendLine("    tr.row-error td { background:#fef2f2; }");
        sb.AppendLine("    .mono { font-family:var(--mono); font-size:12px; }");
        sb.AppendLine("    .issues-box { padding:14px 20px; background:#fef2f2; border-bottom:1px solid #fecaca; }");
        sb.AppendLine("    .issues-box h3 { margin:0 0 8px 0; font-size:13px; color:var(--fail-fg); }");
        sb.AppendLine("    .issues-box ul { margin:0; padding-left:18px; color:var(--fail-fg); }");
        sb.AppendLine("    .issues-box li { margin:4px 0; }");
        sb.AppendLine("    .footer { color:var(--muted); font-size:12px; text-align:center; margin-top:24px; }");
        sb.AppendLine("  </style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        sb.AppendLine("  <div class=\"container\">");

        // Top Summary Header
        sb.AppendLine("    <div class=\"header\">");
        sb.AppendLine("      <div class=\"header-top\">");
        sb.AppendLine("        <h1>ImmutableLedger Offline Verification Report</h1>");
        sb.AppendLine($"        <span class=\"badge {(report.IsValid ? "badge-pass" : "badge-fail")}\">{(report.IsValid ? "PASS" : "FAIL")}</span>");
        sb.AppendLine("      </div>");
        sb.AppendLine($"      <div class=\"meta\">Bundle: <code>{Enc(report.FilePath)}</code></div>");
        sb.AppendLine($"      <div class=\"meta\">Verified: <code>{Enc(generatedUtc)}</code> &middot; Specification: <code>v1 SHA-256</code></div>");
        sb.AppendLine("      <div class=\"summary-grid\">");
        sb.AppendLine($"        <div class=\"summary-item\"><span class=\"summary-label\">Streams</span><span class=\"summary-value\">{report.TotalStreams}</span></div>");
        sb.AppendLine($"        <div class=\"summary-item\"><span class=\"summary-label\">Entries Verified</span><span class=\"summary-value\">{report.TotalEntries}</span></div>");
        sb.AppendLine($"        <div class=\"summary-item\"><span class=\"summary-label\">Signatures Verified</span><span class=\"summary-value\">{report.SignaturesVerified}</span></div>");
        sb.AppendLine($"        <div class=\"summary-item\"><span class=\"summary-label\">Issues Detected</span><span class=\"summary-value\">{totalIssues}</span></div>");
        sb.AppendLine("      </div>");
        sb.AppendLine("    </div>");

        // Parse Errors
        if (report.ParseErrors.Count > 0)
        {
            sb.AppendLine("    <div class=\"section\">");
            sb.AppendLine("      <div class=\"issues-box\">");
            sb.AppendLine("        <h3>Bundle Parse Errors</h3>");
            sb.AppendLine("        <ul>");
            foreach (var err in report.ParseErrors)
            {
                sb.AppendLine($"          <li>{Enc(err)}</li>");
            }

            sb.AppendLine("        </ul>");
            sb.AppendLine("      </div>");
            sb.AppendLine("    </div>");
        }

        // Per-Stream Sections
        foreach (var stream in report.Streams)
        {
            var failingSequences = new HashSet<long>(
                stream.ChainIssues.Select(i => i.SequenceNumber)
                    .Concat(stream.SignatureIssues.Select(i => i.SequenceNumber)));

            sb.AppendLine("    <div class=\"section\">");
            sb.AppendLine("      <div class=\"section-header\">");
            sb.AppendLine("        <div>");
            sb.AppendLine($"          <div class=\"stream-title\">{Enc(stream.StreamId)}</div>");
            sb.AppendLine($"          <div class=\"head-hash\">Head SHA-256: {Enc(stream.LatestHash)}</div>");
            sb.AppendLine("        </div>");
            sb.AppendLine($"        <span class=\"badge {(stream.IsValid ? "badge-pass" : "badge-fail")}\">{(stream.IsValid ? "VALID" : "INVALID")} ({stream.EntriesVerified} entries)</span>");
            sb.AppendLine("      </div>");

            if (stream.ChainIssues.Count > 0 || stream.SignatureIssues.Count > 0)
            {
                sb.AppendLine("      <div class=\"issues-box\">");
                sb.AppendLine("        <h3>Integrity &amp; Signature Violations</h3>");
                sb.AppendLine("        <ul>");
                foreach (var issue in stream.ChainIssues)
                {
                    sb.AppendLine($"          <li><span class=\"mono\">[CHAIN:{Enc(issue.Kind.ToString())}] seq={issue.SequenceNumber} id={Enc(issue.EntryId.ToString("D"))}</span> — {Enc(issue.Message)}</li>");
                }

                foreach (var sigIssue in stream.SignatureIssues)
                {
                    sb.AppendLine($"          <li><span class=\"mono\">[SIGNATURE] seq={sigIssue.SequenceNumber} id={Enc(sigIssue.EntryId.ToString("D"))}</span> — {Enc(sigIssue.Message)}</li>");
                }

                sb.AppendLine("        </ul>");
                sb.AppendLine("      </div>");
            }

            if (entriesByStream.TryGetValue(stream.StreamId, out var entries) && entries.Count > 0)
            {
                factStatesByStream.TryGetValue(stream.StreamId, out var factState);

                sb.AppendLine("      <div class=\"table-wrap\">");
                sb.AppendLine("        <table>");
                sb.AppendLine("          <thead>");
                sb.AppendLine("            <tr>");
                sb.AppendLine("              <th>Seq</th>");
                sb.AppendLine("              <th>Timestamp (UTC)</th>");
                sb.AppendLine("              <th>Event Type</th>");
                sb.AppendLine("              <th>Actor</th>");
                sb.AppendLine("              <th>Lifecycle</th>");
                sb.AppendLine("              <th>Authority Signature</th>");
                sb.AppendLine("              <th>Entry Hash</th>");
                sb.AppendLine("            </tr>");
                sb.AppendLine("          </thead>");
                sb.AppendLine("          <tbody>");

                foreach (var entry in entries)
                {
                    var hasError = failingSequences.Contains(entry.SequenceNumber);
                    var rowClass = hasError ? " class=\"row-error\"" : string.Empty;
                    var (lifecycleLabel, lifecycleBadge) = GetLifecycleBadge(entry, factState);
                    var sigDisplay = FormatSignatureDisplay(entry.AuthoritySignature);
                    var shortHash = entry.EntryHash.Length > 16
                        ? $"{entry.EntryHash[..16]}..."
                        : entry.EntryHash;

                    sb.AppendLine($"            <tr{rowClass}>");
                    sb.AppendLine($"              <td class=\"mono\">{entry.SequenceNumber}</td>");
                    sb.AppendLine($"              <td class=\"mono\">{Enc(entry.TimestampUtc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", CultureInfo.InvariantCulture))}</td>");
                    sb.AppendLine($"              <td>{Enc(entry.EventType)}</td>");
                    sb.AppendLine($"              <td class=\"mono\">{Enc(entry.ActorId)}</td>");
                    sb.AppendLine($"              <td><span class=\"badge {lifecycleBadge}\">{Enc(lifecycleLabel)}</span></td>");
                    sb.AppendLine($"              <td class=\"mono\" title=\"{Enc(entry.AuthoritySignature ?? string.Empty)}\">{Enc(sigDisplay)}</td>");
                    sb.AppendLine($"              <td class=\"mono\" title=\"{Enc(entry.EntryHash)}\">{Enc(shortHash)}</td>");
                    sb.AppendLine("            </tr>");
                }

                sb.AppendLine("          </tbody>");
                sb.AppendLine("        </table>");
                sb.AppendLine("      </div>");
            }

            sb.AppendLine("    </div>");
        }

        sb.AppendLine("    <div class=\"footer\">Generated offline by ImmutableLedger.Cli (zero network calls). Reproducible via SPEC.md v1 SHA-256 hash chain.</div>");
        sb.AppendLine("  </div>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");
        return sb.ToString();
    }

    private static (string Label, string BadgeClass) GetLifecycleBadge(LedgerEntry entry, LedgerStreamFactState? state)
    {
        if (string.Equals(entry.EventType, LedgerAssuranceLevel.FactRevokedEventType, StringComparison.Ordinal))
        {
            return ("Revocation", "badge-neutral");
        }

        if (string.Equals(entry.EventType, LedgerAssuranceLevel.FactSupersededEventType, StringComparison.Ordinal))
        {
            return ("Supersession", "badge-neutral");
        }

        if (state is not null)
        {
            if (state.IsRevoked(entry.EntryId))
            {
                return ("Revoked", "badge-fail");
            }

            if (state.IsSuperseded(entry.EntryId))
            {
                return ("Superseded", "badge-warn");
            }
        }

        return ("Active", "badge-pass");
    }

    private static string FormatSignatureDisplay(string? signature)
    {
        if (string.IsNullOrWhiteSpace(signature))
        {
            return "—";
        }

        return signature.Length > 32 ? $"{signature[..32]}..." : signature;
    }

    private static string Enc(string value) => WebUtility.HtmlEncode(value);
}
