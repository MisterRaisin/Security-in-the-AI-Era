| Test | LLM finding | Check | Observed |
|---|---|---|---|
| M05 | L2 | `onclick` in create-response / fresh-query / DB | true / false / false |
| M06 | L3 | quote survives in alignment/caption/service/id (stored JSON) | true / true / true / true |
| M07 | L4 | quote survives in URL host / path | true / false |
| M08 | L6 | `onclick` in DB after create path / after update(bulk_update) path | false / false |
| M09 | L11 | file url `https://example.invalid/p4host.pdf` returned as | http://localhost:8000/media/file_upload/probe.pdf (early attempt, superseded by `M09_file_url_summary.md`) |
| M09 | L11 | file url `//example.invalid/p4host.pdf` returned as | http://localhost:8000/media/file_upload/probe.pdf (early attempt, superseded by `M09_file_url_summary.md`) |
| M10 | L12 | plainText stored raw in DB / returned raw in JSON | true / true |
