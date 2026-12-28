# PhishGuard

A small web app that estimates whether a link is a phishing link. You paste a URL, and a machine-learning model rates it and shows which parts of the URL counted most.

It only looks at the text of the URL and never opens the link.

## How it works

1. `app.py` turns the URL into 32 numbers, such as its length, its digits and dots, whether it uses HTTPS or an IP address, and whether it contains words like "login" or "verify".
2. A Random Forest model decides between phishing and legitimate, and gives its confidence.
3. [SHAP](https://github.com/shap/shap) shows the five features that raised or lowered the risk the most.

## Results

The model was trained on 405,756 URLs and tested on 101,440 others:

| Measure | Result |
|---|---|
| Accuracy | 90% |
| Phishing links it finds (recall) | 71% |
| Phishing warnings that are right (precision) | 81% |

So it misses about 3 in 10 phishing links, and about 1 in 5 of its warnings is wrong. The notebook also compares it with logistic regression, a decision tree, Extra Trees, XGBoost and CatBoost.

## Set it up

The trained model is larger than GitHub's 100 MB file limit, so it isn't in this repository. You create it once with the notebook. The notebook was made with Python 3.11.

**1. Install**

```bash
git clone https://github.com/AdityaSinghShishodia/PhishGuard.git
cd PhishGuard
python -m venv .venv
.venv\Scripts\activate        # Windows
source .venv/bin/activate     # macOS or Linux
pip install -r requirements.txt
```

**2. Add the data**

The dataset isn't included either. You need a CSV file with two columns: `URL`, and `Label` with the value `good` or `bad`.

**3. Train the model**

Open `notebook/01_data_understanding.ipynb` and change the file path in the first cell to your CSV file. Run the cells from the top to the one that saves `phishing_rf_model.joblib` and `feature_names.joblib`. Then create a `models` folder next to `app.py` and move both files into it.

**4. Start the app**

```bash
python app.py
```

Open http://127.0.0.1:5000 and paste a link.

`app.py` starts Flask in debug mode, which is meant for your own computer only. Turn it off before you put the app online.

## What's in here

| Path | What it is |
|---|---|
| `app.py` | The web app and the code that reads a URL |
| `templates/`, `static/` | The page and its styles |
| `notebook/` | Data cleaning, training and model comparison |
| `requirements.txt` | The Python packages it needs |

## Limits

This is a learning project, not a security product. A "legitimate" result doesn't mean a link is safe. The model doesn't look at the page itself, and it can't see where a shortened link leads.

## Contributing

Bug reports and pull requests are welcome. For a larger change, please open an issue first.

## Licence

[MIT](LICENSE)
