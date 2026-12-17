# Hoe controleert een andere organisatie het mandaat?

[Terug naar de demo](../README.nl.md) · [Opname · 64 s](agent-delegation-proof.nl.mp4)

Lindevoort   /   Lokale test · samenvatting

| Stap | Gebeurtenis | Uitkomst | Detail |
| --- | --- | --- | --- |
| 1 | Het register accepteert het mandaat voor één inkomensvraag. | OK | `SD-JWT VC / inkomen` |
| 2 | Een ander dossier valt buiten de opdracht. | OK | `bevoegdheid / dossier` |
| 3 | Het register weigert de herhaalde presentatie. | OK | `sleutelbinding` |
| 4 | Na verversing van de statuslijst werkt de intrekking. | OK | `statuslijst / lokale kopie` |
| 5 | Een uitgever buiten de vertrouwenslijst wordt geweigerd. | OK | `uitgever / vertrouwenslijst` |
| 6 | De noodstop blokkeert de agentsleutel. | OK | `agent / sleutel` |
| 7 | Uitgever en register controleren hun eigen logketen. | OK | `uitgever / controleur` |
