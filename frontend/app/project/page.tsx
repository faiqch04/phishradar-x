import Link from "next/link";

/* ============================================================================
   PROJECT LINKS — edit these in ONE place.
   - github:       the public GitHub repository for this project
   - dataset:      dataset folder in the repository (CSV files + README)
   - report:       project report PDF (served from /public)
   - presentation: presentation PPTX (served from /public)
   - youtube:      presentation voiceover video — PLACEHOLDER until uploaded
   - linkedin:     LinkedIn post — PLACEHOLDER until published
   Do not replace the "#" placeholders with invented URLs; update them only
   with the real links once they exist.
============================================================================ */
const PROJECT_LINKS = {
  github: "https://github.com/faiqch04/phishradar-x",
  dataset: "https://github.com/faiqch04/phishradar-x/tree/main/dataset",
  report: "/project-report.pdf",
  presentation: "/project-presentation-premium.pptx",
  youtube: "https://youtu.be/N5P3KIh-blw",
  linkedin: "https://lnkd.in/p/gBTjj3DC",
};

export default function ProjectPage() {
  return (
    <div className="container">
      <div className="hero">
        <h1>PHISH<span>RADAR X</span> — Project</h1>
        <p className="muted" style={{ fontSize: 18 }}>
          Deep Learning Semester Project · Faiq Bin Tariq · Superior University Lahore · Deep Learning (CAI601310)
        </p>
      </div>

      <div className="card">
        <h3>About — the problem</h3>
        <p className="muted">
          Phishing is one of the most common ways people lose accounts and money online: a fake login
          page or a convincing email tricks the victim into handing over passwords or payment details.
          PHISHRADAR X is a real-time phishing detection system. A user pastes a URL, an email, a QR
          code image, or a whole list of URLs, and the system returns a risk score (0–100), a
          classification (Safe / Suspicious / Phishing), a severity level, and a plain-language
          explanation with a check-by-check breakdown of <i>why</i> that score was given.
        </p>
        <p className="muted">
          The system combines three layers: a trained Gradient Boosting model, a Deep Learning
          multi-layer perceptron (MLP) neural network, expert heuristic rules, and live checks
          (safe redirect resolution, domain age via RDAP, TLS certificate inspection, and optional
          threat-intelligence lookups). Every scan is stored in a database and appears instantly on
          a live WebSocket threat radar.
        </p>
      </div>

      <div className="card">
        <h3>Dataset &amp; code details</h3>
        <p className="muted">
          <b>URL dataset:</b> 1,904 rows (1,004 legitimate / 900 phishing), including <b>300 real
          phishing URLs from the OpenPhish community feed</b> (a secondary dataset of live reported
          attacks). The remaining rows are programmatically generated brand-spoof patterns and
          ordinary URLs, plus exact official brand pages so the models learn that real login pages
          are safe. <b>Email dataset:</b> 1,000 rows (500 legitimate / 500 phishing), programmatically
          generated. Raw rows ship in the repository under <a href={PROJECT_LINKS.dataset} target="_blank" rel="noreferrer"><code>dataset/</code></a> with a README
          describing sources and labelling.
        </p>
        <p className="muted">
          Each URL and email is converted to <b>20 numeric features</b> (length, entropy, brand-spoof
          flags, suspicious keywords, header authentication results, and more) by
          <a href="https://github.com/faiqch04/phishradar-x/blob/main/backend/ml/features.py" target="_blank" rel="noreferrer"><code> backend/ml/features.py</code></a>.
        </p>
        <p className="muted"><b>Models and measured results</b> (held-out test split of the datasets above — test-set numbers, not a claim about arbitrary in-the-wild phishing):</p>
        <ul className="muted">
          <li><b>Gradient Boosting (URL)</b> — accuracy 0.9869, F1 0.9854 (test 381 rows). Weights: <a href="https://raw.githubusercontent.com/faiqch04/phishradar-x/main/backend/ml/url_model.pkl" target="_blank" rel="noreferrer"><code>backend/ml/url_model.pkl</code></a></li>
          <li><b>Gradient Boosting (Email)</b> — accuracy 1.0000, F1 1.0000 (test 200 rows). Weights: <a href="https://raw.githubusercontent.com/faiqch04/phishradar-x/main/backend/ml/email_model.pkl" target="_blank" rel="noreferrer"><code>backend/ml/email_model.pkl</code></a></li>
          <li><b>Deep Learning MLP (URL)</b> — neural network 20 → 128 → 64 → output, ReLU + Adam: accuracy 0.9738, F1 0.9709 (test 381 rows). Weights: <a href="https://raw.githubusercontent.com/faiqch04/phishradar-x/main/backend/ml/dl/dl_url_mlp.pkl" target="_blank" rel="noreferrer"><code>backend/ml/dl/dl_url_mlp.pkl</code></a></li>
          <li><b>Deep Learning MLP (Email)</b> — same architecture: accuracy 1.0000, F1 1.0000 (test 200 rows). Weights: <a href="https://raw.githubusercontent.com/faiqch04/phishradar-x/main/backend/ml/dl/dl_email_mlp.pkl" target="_blank" rel="noreferrer"><code>backend/ml/dl/dl_email_mlp.pkl</code></a></li>
        </ul>
        <p className="muted">
          Final live score = 70% Gradient Boosting + 30% heuristic rules, plus live-check bonuses.
          The Deep Learning model is shown on every scan as its own named check in the score
          breakdown (display-only — it does not change the final score). Full architecture, feature
          order and loading code: <a href="https://github.com/faiqch04/phishradar-x/blob/main/backend/ml/dl/MODEL_CARD.md" target="_blank" rel="noreferrer"><code>backend/ml/dl/MODEL_CARD.md</code></a> and
          <a href="https://github.com/faiqch04/phishradar-x/blob/main/backend/ml/dl/predict_dl.py" target="_blank" rel="noreferrer"><code> backend/ml/dl/predict_dl.py</code></a> in the repository.
        </p>
        <p className="muted">
          Training code: <a href="https://github.com/faiqch04/phishradar-x/blob/main/backend/ml/train_model.py" target="_blank" rel="noreferrer"><code>backend/ml/train_model.py</code></a> (Gradient
          Boosting) and <a href="https://github.com/faiqch04/phishradar-x/blob/main/backend/ml/train_dl.py" target="_blank" rel="noreferrer"><code>backend/ml/train_dl.py</code></a> (Deep Learning
          MLP). Live scan engine: <a href="https://github.com/faiqch04/phishradar-x/blob/main/backend/ml/predictor.py" target="_blank" rel="noreferrer"><code>backend/ml/predictor.py</code></a>.
        </p>
      </div>

      <div className="card">
        <h3>Live demo — try the model</h3>
        <p className="muted">Create a free account, then run real predictions:</p>
        <p>
          <Link href="/scan/url"><button className="btn">Scan a URL</button></Link>{" "}
          <Link href="/scan/email"><button className="btn secondary">Scan an Email</button></Link>{" "}
          <Link href="/scan/qr"><button className="btn secondary">Scan a QR Code</button></Link>{" "}
          <Link href="/scan/bulk"><button className="btn secondary">Bulk Scan (up to 100 URLs)</button></Link>
        </p>
      </div>

      <div className="card">
        <h3>Project links</h3>
        <ul>
          <li><a href={PROJECT_LINKS.github} target="_blank" rel="noreferrer">GitHub Repository</a> — full source code, dataset and trained model weights</li>
          <li><a href={PROJECT_LINKS.dataset} target="_blank" rel="noreferrer">Dataset</a> — URL & email datasets (CSV files) with sources and labelling notes</li>
          <li><a href={PROJECT_LINKS.report}>Project Report (PDF)</a> — problem, dataset, architecture, training and results</li>
          <li><a href={PROJECT_LINKS.presentation}>Presentation (PPTX)</a> — slides with voiceover script in the speaker notes</li>
          <li>{PROJECT_LINKS.youtube === "#"
            ? <span className="muted">YouTube Video — <b>Coming soon</b></span>
            : <a href={PROJECT_LINKS.youtube} target="_blank" rel="noreferrer">YouTube Video</a>}</li>
          <li>{PROJECT_LINKS.linkedin === "#"
            ? <span className="muted">LinkedIn Post — <b>Coming soon</b></span>
            : <a href={PROJECT_LINKS.linkedin} target="_blank" rel="noreferrer">LinkedIn Post</a>}</li>
        </ul>
      </div>
    </div>
  );
}
