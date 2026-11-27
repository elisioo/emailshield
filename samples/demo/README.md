# EmailSentry demo emails

Upload these five `.eml` files individually using **Upload File**, then select **Scan Now**. You can also open an `.eml` in a text editor and paste its complete contents into **Paste Email**.

The first two represent ordinary messages; the other three demonstrate suspicious indicators. These are fictional training examples, not real emails or proof of detection accuracy on real-world messages. Low risk means no or few matching indicators, not verified safety. Do not use the scores as a guarantee that an email is legitimate.

The results below were checked using the app's current analyzer:

| File | Expected score | Expected risk | Expected findings |
| --- | --- | --- | --- |
| `01_low_risk_team_meeting.eml` | 0/100 | Low |  |
| `02_low_risk_newsletter.eml` | 0/100 | Low |  |
| `03_medium_risk_account_request.eml` | 26/100 | Medium | CREDENTIAL_REQUEST, URGENCY |
| `04_high_risk_payment_fraud.eml` | 95/100 | High | URL_IP_ADDRESS, PAYMENT_CHANGE, SENDER_REPLY_DOMAIN, URL_HTTP, URGENCY |
| `05_high_risk_disguised_attachment.eml` | 85/100 | High | DANGEROUS_FILE_EXTENSION, DOUBLE_EXTENSION, SENDER_REPLY_DOMAIN, URGENCY |

All names and addresses are fictional. Website domains use reserved example names, and the numeric link uses a documentation IP address. The attachment in file 05 contains only inert plain text; its filename intentionally triggers executable and double-extension checks. No actual malware is included.
