
import re
import pickle
from datetime import datetime
from urllib.parse import urlparse

import dns
import requests
import whois
import pandas as pd
from bs4 import BeautifulSoup

class Model:
    def __init__(self):
        # Nạp mô hình và scaler
        with open("phishing_training.pkl", "rb") as f:
            data = pickle.load(f)
            self.scaler = data["scaler"]
            self.model = data["model"]

    def extract_features(self, url) -> pd.DataFrame:

        #Kiểm tra xem url có giao thức http hay https chưa
        if not url.startswith("http") and not url.startswith("https"):
            url = "http://"+url

        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        digits_url = sum(c.isdigit() for c in url)
        digits_host = sum(c.isdigit() for c in hostname)

        login_form = 0
        submit_email = 0
        iframe = 0
        popup_window = 0
        empty_title = 0
        domain_in_title = 0
        domain_age = 0
        domain_registration_length = 0

        #Mở web từ url để lấy mã html
        try:
            resp = requests.get(
                url=url,
                headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0"},
            )
            soup = BeautifulSoup(resp.text, "html.parser")


            forms = soup.find_all("form")
            for form in forms:
                if form.find("input", {"type": "password"}):
                    login_form = 1
                # submit_email: input type=email or mailto action
                if form.find("input", {"type": "email"}) or (form.get("action") and "mailto:" in form.get("action")):
                    submit_email = 1

            # iframe
            if soup.find("iframe"):
                iframe = 1

            # popup_window: tìm window.open trong script tags (heuristic)
            scripts = soup.find_all("script")
            for s in scripts:
                if s.string and "window.open" in s.string:
                    popup_window = 1
                    break

            # title checks
            title_tag = soup.find("title")
            if not title_tag or not title_tag.text.strip():
                empty_title = 1
            else:
                title_text = title_tag.text.lower()
                if hostname and hostname.split(".")[0].lower() in title_text:
                    domain_in_title = 1

        except Exception as e:
            print(e)

        try:
            w = whois.whois(hostname)
            creation = w.creation_date
            expiration = w.expiration_date
            if isinstance(creation, list):
                creation = creation[0]
            if isinstance(expiration, list):
                expiration = expiration[0]

            # Chuẩn hóa timezone về cùng loại
            if creation and creation.tzinfo is not None:
                creation = creation.replace(tzinfo=None)
            if expiration and expiration.tzinfo is not None:
                expiration = expiration.replace(tzinfo=None)

            domain_age = (datetime.now() - creation).days if creation else 0
            domain_registration_length = (expiration - creation).days if (creation and expiration) else 0
            #print(w)
        except Exception as e:
            print(e)

        try:
            answers = dns.resolver.resolve(hostname, "A")
            dns_record = 1 if answers else 0
        except Exception as e:
            dns_record = 0

        try:
            search_url = f"https://www.google.com/search?q=site:{hostname}"
            r = requests.get(
                search_url,
                headers={
                    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0"}
            )
            google_index = 0 if "did not match any documents" in r.text else 1
        except Exception as e:
            print("Google index check failed:", e)
            google_index = 0

        #Đưa vào đặc trưng
        features = {
            "length_url": len(url),
            "length_hostname": len(hostname),
            "nb_dots": url.count("."),
            "nb_hyphens": url.count("-"),
            "nb_at": url.count("@"),
            "nb_qm": url.count("?"),
            "nb_and": url.count("&"),
            "nb_or": url.count("|"),
            "nb_eq": url.count("="),
            "nb_slash": url.count("/"),
            "prefix_suffix": 1 if "-" in hostname else 0,
            "tld_in_subdomain": 1 if re.search(r"\.(com|net|org|info|biz)\.", hostname) else 0,
            "nb_subdomains": len(hostname.split(".")) - 2 if len(hostname.split(".")) > 2 else 0,
            "shortening_service": 1 if re.search(r"(bit\.ly|goo\.gl|t\.co|tinyurl\.com|ow\.ly|is\.gd|buff\.ly|adf\.ly)", url) else 0,
            "ratio_digits_url": digits_url / len(url) if len(url) else 0,
            "ratio_digits_host": digits_host / len(hostname) if len(hostname) else 0,
            "char_repeat": 1 if re.search(r"(.)\1{2,}", url) else 0,
            #kết quả html trả về
            "login_form": login_form,
            "submit_email": submit_email,
            "iframe": iframe,
            "popup_window": popup_window,
            "empty_title": empty_title,
            "domain_in_title": domain_in_title,
            "domain_age": domain_age,
            "domain_registration_length": domain_registration_length,
            "dns_record": dns_record,
            "google_index": google_index,
        }

        print(features)

        df = pd.DataFrame([features])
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
