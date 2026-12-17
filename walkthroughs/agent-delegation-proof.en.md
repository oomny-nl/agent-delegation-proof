# How does another organization verify an agent’s authority?

[Back to the lab](../README.md) · [Recording · 64 s](agent-delegation-proof.en.mp4)

Lindevoort   /   Local run · summary of checks

| Step | Event | Result | Detail |
| --- | --- | --- | --- |
| 1 | The registry verifies delegated access for one income check. | OK | `SD-JWT VC / income` |
| 2 | A request for a different file falls outside the scope of delegation. | OK | `scope / resource` |
| 3 | A repeated presentation is refused. | OK | `key binding` |
| 4 | Revocation takes effect after a status list refresh. | OK | `status list / cache` |
| 5 | The registry rejects an issuer outside its trust list. | OK | `issuer / trust list` |
| 6 | The emergency stop blocks the agent key. | OK | `agent / key` |
| 7 | Both the issuer and registry check their audit trails. | OK | `issuer / verifier` |
