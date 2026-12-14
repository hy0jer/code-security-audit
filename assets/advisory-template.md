# Private security report (draft, review before sending)

**Title:** <Vulnerability type> in <component> allows <actor> to <impact>
**Affected:** <package>, versions <range or "tested at commit X">
**Severity (proposed):** <level>, CVSS <vector>
**CWE:** <CWE-ID>

## Summary
<Two or three sentences.>

## Preconditions
<Who can exploit it, required configuration, whether default deployments are affected.>

## Details
<Data flow with permalinks to path#Lnn at a fixed commit. Explain why existing checks do not stop it.>

## Proof of concept
<Minimal, harmless, local-only steps. Expected vs actual output. Negative control.>

## Impact
<What is demonstrated. Label anything that is inferred.>

## Suggested fix
<Patch or approach, plus a regression test.>

## Notes
<How it was found, incl. AI assistance if the project asks for disclosure. Contact. Proposed disclosure timeline.>
