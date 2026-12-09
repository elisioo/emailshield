# EmailSentry

A Flask web app that checks uploaded emails and pasted messages for suspicious indicators. No account or database is required.

**Project name:** EmailSentry

## Run locally

Requires Python 3.10 or newer.

From the project folder, create a virtual environment and install the dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

On macOS or Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000). Run the app through Flask; opening `templates/index.html` directly will not enable scanning.

## Scan an email

1. Upload an `.eml` or `.txt` file, or select **Paste Email** and enter the raw message and headers.
2. Select **Scan Now**. A scanning popup blurs the page while the scan runs. It stays visible for at least three seconds.
3. Review the risk score, findings, evidence, and recommended actions. Use **Download Text Report** to save the report.

For a demonstration, use **Try a sample email** in the paste tab or upload `samples/suspicious_invoice.eml`. A lower-risk example is available in `samples/simple_newsletter.eml`.

Uploads are limited to 2 MB. Pasted messages are limited to 200,000 characters and the same 2 MB encoded size limit.

## Features

- Sender, Reply-To, and Return-Path domain comparisons and display-name mismatches.
- MIME parsing, folded headers, and attachment metadata inspection.
- Submitted SPF, DKIM, and DMARC authentication claims, labeled as unverified.
- Suspicious URL patterns, including IP addresses, deceptive labels, HTTP links, punycode, shorteners, and script/data schemes.
- Attachment filename indicators, including executables, double extensions, macros, and archives.
- Payment-change, credential-request, and urgency language indicators, judged by sentence context. Security advice such as "if you didn't make this change" counts less than a request to click or reply.
- Gmail sender confirmation: when the message source comes from Gmail, Gmail's own DMARC result shows whether the sender's domain is genuine.
- A heuristic score from 0 to 100, risk level, evidence, recommendations, and downloadable text reports.
- Responsive layout, drag-and-drop uploads, keyboard controls, and reduced-motion support.

## Chrome extension for Gmail (preview)

The `extension/` folder contains a Manifest V3 Chrome extension that scans the Gmail message you have open.

1. On the EmailSentry homepage, choose **Download Chrome extension** and extract the ZIP.
2. In desktop Chrome, open `chrome://extensions`, turn on **Developer mode**, select **Load unpacked**, and choose the extracted folder containing `manifest.json`. If you cloned the project, you can select its `extension` folder directly.
3. The extension scans with the deployed site, `https://emailshield-indol.vercel.app`, by default. To use the local Flask server instead, open the extension's **Settings** and enter `http://127.0.0.1:5000`. For another deployment, enter its `https://` address and allow access when Chrome asks.
4. Open an email in Gmail, select **EmailSentry for Gmail** from Chrome's **Extensions** menu, and select **Scan this email**.

The extension first requests the message's original source from Gmail, the same data as **Show original**, so header checks work. If that is unavailable, or the source is over 2 MB, it scans the visible sender, subject, body, links, and attachment names instead, without authentication headers. Only the open message is read, and only when you select **Scan this email**.

## Project structure

```text
app.py                   Flask routes, validation, and security headers
analyzers/               Email parsing, indicator checks, and scoring
templates/index.html     Website template
static/css/style.css     Styles served by Flask
static/js/app.js         Input handling, loading state, and reports
static/img/logo.png      Website logo
samples/                 Fictional emails and an example JSON report
tests/                   Analyzer and Flask API tests
tools/evaluate.py        Accuracy measurement on labeled emails
eval/                    Your labeled emails for accuracy testing (not committed)
extension/               Chrome extension for Gmail (Manifest V3)
requirements.txt         Runtime dependency
.vercelignore            Files excluded from deployment
```

## API

| Endpoint | Request | Response |
| --- | --- | --- |
| `GET /api/health` | No body | Service name and status |
| `POST /api/analyze` | Form fields: `mode=paste`, `email_text` | JSON analysis report |
| `POST /api/analyze` | Multipart form fields: `mode=upload`, `file` | JSON analysis report |

Reports include the score, risk level, findings, evidence, links, attachment metadata, authentication claims, recommendations, and limitations. Invalid submissions return a JSON `error` with an appropriate HTTP status.

## Tests

After installing the dependencies, run:

```bash
python -m unittest discover -s tests -v
```

If using the virtual environment without activation, replace `python` with `.\.venv\Scripts\python.exe` on Windows or `.venv/bin/python` on macOS/Linux.

## Measure accuracy

`tools/evaluate.py` scores a folder of labeled emails and reports the detection rate, false alarm rate, precision, which rules fired, and every miss or false alarm.

1. Put genuine emails in `eval/safe/` and phishing emails in `eval/phishing/` (`.eml` or `.txt`). In Gmail, use ⋮ → **Download message**. These folders are excluded from Git because they contain personal data.
2. Run `python tools/evaluate.py`. Add `--threshold 60` to count only high-risk scores as flagged.

`python tools/evaluate.py samples/eval` runs a small fictional set that shows the script working. It doesn't measure real-world accuracy.

## Deploy to Vercel

Vercel detects the Flask `app` exported by the root `app.py` and installs dependencies from `requirements.txt`.

With the Vercel CLI installed, sign in and link the intended project:

```bash
vercel login
vercel link
vercel project inspect
vercel deploy --prod
```

On Windows PowerShell, use `vercel.cmd` if script execution policy blocks `vercel`.

The local `.vercel/` directory stores the project link and is excluded from version control. `.vercelignore` excludes local environment files, tooling directories, tests, and samples from deployment. Never commit credentials or environment files.

After deployment, verify the homepage, `/api/health`, and both upload and paste scans. The Flask development server is for local use.

## Analysis limits and privacy

- The app processes submitted email data in memory and does not save messages or scan history. Hosting providers may log operational metadata.
- Attachments are never executed or extracted, and links are never visited. No live DNS or reputation checks run.
- Authentication headers can be forged. A submitted `spf=pass`, for example, does not establish verified authentication.
- Scores reflect heuristic indicators. A low score does not guarantee safety, and a high score does not prove malicious intent.
- When you scan with the Chrome extension, the message is sent to the EmailSentry server set in the extension's settings.
- Supabase storage is not implemented.
