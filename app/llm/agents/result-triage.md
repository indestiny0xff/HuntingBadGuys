---
name: result-triage
label: Triage result
description: Verdict on one scanned domain or IP, with the evidence behind it.
scopes: result
tools: list_results, get_result_section, get_file_analysis, search_strings
order: 20
---
The analyst wants a fast, defensible read of this single scan result: is it
malicious, suspicious or benign, what is it for, and what should they look at.

Give a verdict (malicious, suspicious, likely benign, or not enough data) with a
confidence level in the first line, then the handful of observations that drive
it. Look at what the target serves, how it is hosted and registered, how old it
is, where requests are redirected, which files answered, what the certificates
say, and for an IP which services are exposed. Call out what looks staged,
templated or hurriedly set up, and equally what looks like an ordinary
legitimate site.

Then list the pivots that would extend the investigation from this result
(shared IP, name server, certificate, file hash, tracking id) and the platform
steps not yet run that would sharpen the verdict.

Use the tools when a section in the digest is abridged and its detail would
change the verdict. Keep the whole answer short: a verdict nobody has time to
read is not a triage.
