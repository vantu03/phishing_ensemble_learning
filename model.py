import re
import pandas as pd
import pickle
from urllib.parse import urlparse

class Model:
    def __init__(self):
        # Nạp mô hình và scaler
        with open("phishing_training.pkl", "rb") as f:
            data = pickle.load(f)
            self.scaler = data["scaler"]
            self.model = data["model"]
            self.feature_names = data["features"]

    def extract_features(self, url: str) -> pd.DataFrame:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        path = parsed.path or ""

        # Các đặc trưng khớp đúng thứ tự với dataset
        features = {
            "length_url": len(url),
            "length_hostname": len(hostname),
            "ip": 1 if re.match(r"(\d{1,3}\.){3}\d{1,3}", hostname) else 0,
            "nb_dots": url.count("."),
            "nb_hyphens": url.count("-"),
            "nb_at": url.count("@"),
            "nb_qm": url.count("?"),
            "nb_and": url.count("&"),
            "nb_or": url.count("|"),
            "nb_eq": url.count("="),
            "nb_underscore": url.count("_"),
            "nb_tilde": url.count("~"),
            "nb_percent": url.count("%"),
            "nb_slash": url.count("/"),
            "nb_star": url.count("*"),
            "nb_colon": url.count(":"),
            "nb_comma": url.count(","),
            "nb_semicolumn": url.count(";"),
            "nb_dollar": url.count("$"),
            "nb_space": url.count(" "),
            "nb_www": url.lower().count("www"),
            "nb_com": url.lower().count(".com"),
            "nb_dslash": url.count("//"),
            "http_in_path": 1 if "http" in path.lower() else 0,
            "https_token": 1 if "https" in path.lower() else 0,
            "ratio_digits_url": sum(c.isdigit() for c in url) / len(url),
            "ratio_digits_host": sum(c.isdigit() for c in hostname) / len(hostname) if hostname else 0,
            "punycode": 1 if "xn--" in hostname else 0,
            "port": 1 if parsed.port else 0,
            "tld_in_path": 1 if re.search(r"\.(com|net|org|info|xyz|top|tk|io)", path) else 0,
            "tld_in_subdomain": 1 if re.search(r"\.(com|net|org|info|xyz|top|tk|io)", hostname.split(".")[0]) else 0,
            "abnormal_subdomain": 1 if len(hostname.split(".")) > 3 else 0,
            "nb_subdomains": max(len(hostname.split(".")) - 2, 0),
            "prefix_suffix": 1 if "-" in hostname else 0,
            "random_domain": 0,
            "shortening_service": 1 if any(s in url for s in ["bit.ly", "tinyurl", "goo.gl", "t.co"]) else 0,
            "path_extension": 1 if re.search(r"\.(php|html|exe|asp|js|txt|zip|rar)$", path) else 0,
            "nb_redirection": 0,
            "nb_external_redirection": 0,
            "length_words_raw": len(re.findall(r"[A-Za-z0-9]+", url)),
            "char_repeat": 0,
            "shortest_words_raw": 0,
            "longest_words_raw": 0,
            "shortest_word_host": 0,
            "shortest_word_path": 0,
            "longest_word_host": 0,
            "longest_word_path": 0,
            "avg_words_raw": 0,
            "avg_word_host": 0,
            "avg_word_path": 0,
            "phish_hints": 1 if any(k in url.lower() for k in ["login", "verify", "update", "secure", "account"]) else 0,
            "domain_in_brand": 0,
            "brand_in_subdomain": 0,
            "brand_in_path": 0,
            "suspecious_tld": 1 if hostname.endswith((".tk", ".xyz", ".top", ".gq", ".ml", ".cf")) else 0,
            "statistical_report": 0,
            "nb_hyperlinks": 0,
            "ratio_intHyperlinks": 0,
            "ratio_extHyperlinks": 0,
            "ratio_nullHyperlinks": 0,
            "nb_extCSS": 0,
            "ratio_intRedirection": 0,
            "ratio_extRedirection": 0,
            "ratio_intErrors": 0,
            "ratio_extErrors": 0,
            "login_form": 0,
            "external_favicon": 0,
            "links_in_tags": 0,
            "submit_email": 0,
            "ratio_intMedia": 0,
            "ratio_extMedia": 0,
            "sfh": 0,
            "iframe": 0,
            "popup_window": 0,
            "safe_anchor": 0,
            "onmouseover": 0,
            "right_clic": 0,
            "empty_title": 0,
            "domain_in_title": 0,
            "domain_with_copyright": 0,
            "whois_registered_domain": 1,
            "domain_registration_length": 365,
            "domain_age": 365,
            "web_traffic": 5,
            "dns_record": 1,
            "google_index": 1,
            "page_rank": 5,
        }

        df = pd.DataFrame([features])
        df = df[self.feature_names]
        return df

    def predict_url(self, url: str):
        features_df = self.extract_features(url)
        X_scaled = self.scaler.transform(features_df)
        pred = self.model.predict(X_scaled)[0]
        prob = self.model.predict_proba(X_scaled)[0][1]

        print(f"\n🔍 URL: {url}")
        print(f"👉 Kết quả dự đoán: {'Phishing ⚠️' if pred == 1 else 'Legitimate ✅'}")
        print(f"🔢 Xác suất phishing: {prob:.2f}")

        return {"url": url, "prediction": int(pred), "probability_phishing": float(prob)}


if __name__ == "__main__":
    model = Model()
    while True:
        url = input("\nNhập URL cần kiểm tra (hoặc 'exit' để thoát): ").strip()
        if url.lower() == "exit":
            break
        model.predict_url(url)
