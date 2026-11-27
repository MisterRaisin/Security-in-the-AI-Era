| Case | file input | Result |
|---|---|---|
| off-storage https host | `http://localhost:8000/media/https://example.invalid/p4host.pdf` | returned: https://example.invalid/p4host.pdf |
| protocol-relative host | `http://localhost:8000/media///example.invalid/p4host.pdf` | returned: //example.invalid/p4host.pdf |
| non-netloc scheme (control) | `http://localhost:8000/media/javascript:void(0)` | returned: http://localhost:8000/media/javascript%3Avoid(0) |
| plain in-storage (control) | `http://localhost:8000/media/file_upload/probe.pdf` | returned: http://localhost:8000/media/file_upload/probe.pdf |
