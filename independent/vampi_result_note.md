# VAmPI run, frozen framework (sha256 in results/framework_frozen.sha256)
Differential vulnerabilities (vampi_ground_truth.json): V01..V05
Detected (3/5): V02 (cross-user password change, confirmed functionally by logging
in as the victim with the new password, since the field is never exposed by a GET
and so cannot be confirmed by re-reading state), V03 (admin=true at registration),
V04 (login user enumeration).
Missed (2/5): V01 (cross-user book read; the tool's own GET /createdb call, issued
while probing for live undocumented endpoints, resets the in-memory book store and
erases the attacker-readable secret before the BOLA probe runs - confirmed by
re-running with /createdb excluded from the spec, where V01 is detected), V05
(ReDoS on PUT .../email; out of scope for the current modules, which test for
crashes/latency on sensitive flows, not regex complexity).
False positives on safe target: 0 (three runs identical).
Precision = 3/3 = 1.000, Recall = 3/5 = 0.600, F1 = 0.750.
"Security headers missing" (API8) fires on both targets, as expected (VAmPI sets
no such headers either way); not in the differential ground truth, not counted.
