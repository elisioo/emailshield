# Accuracy evaluation set

Put real labeled emails here to measure EmailSentry's accuracy:

```text
eval/safe/        genuine emails (.eml or .txt)
eval/phishing/    phishing emails (.eml or .txt)
```

Then run `python tools/evaluate.py`.

- **Safe emails:** in Gmail, open a message, select ⋮ → **Download message**. Include tricky genuine ones: security alerts, password resets, receipts, newsletters.
- **Phishing emails:** use clear phishing from your spam folder (downloaded the same way) or a public research corpus.

These folders are excluded from Git, because real emails contain personal information. Only this README is committed.

For a quick demo without real emails, run `python tools/evaluate.py samples/eval`. That small set is fictional and was written alongside the rules, so it only shows the script working. It does not measure real-world accuracy.
