# MAILSHIELD Security Design

MAILSHIELD is a defensive cybersecurity tool and treats all analyzed emails, headers, URLs, and uploaded files as **untrusted input**.

## Core Security Controls

1. **No Attachment Execution**: Uploaded `.eml` or `.txt` files are parsed as passive text/MIME structures. Attachments are never extracted to disk or executed.
2. **No URL Fetching**: Suspicious URLs are never opened, resolved via DNS, or fetched over HTTP/HTTPS during feature extraction or classification. `src/features/url_features.py` performs strictly passive lexical parsing via `urllib.parse` and `ipaddress`.
3. **Heuristic Boundaries**: Lexical indicators (IP hosts, URL shorteners, punycode, urgency keywords, display-name formatting) are treated as statistical signals, never as standalone verdicts or proof of sender authenticity (SPF/DKIM/DMARC).
3. **Strict Upload Validation**: Only `.txt` and `.eml` extensions are permitted, with a configurable maximum size (default 5 MB) enforced before parsing.
4. **Safe Rendering**: Email bodies and headers are never rendered with `unsafe_allow_html=True` or raw HTML injection in Streamlit.
5. **Data Minimization**: Sensitive email contents are not persisted unnecessarily; analysis history stores metadata and classification results rather than raw full-body dumps where avoidable.
6. **Secrets & Network**: No secrets are hardcoded (`.env` is gitignored), and no external network services are introduced.
