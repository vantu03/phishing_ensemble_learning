import re
import pickle
from datetime import datetime
from urllib.parse import urlparse
import dns.resolver
import requests
import whois
import pandas as pd
from bs4 import BeautifulSoup
from googleapiclient.discovery import build


class Model:
    def __init__(self):
        # Nạp mô hình và scaler
        with open("phishing_training.pkl", "rb") as f:
            data = pickle.load(f)
            self.scaler = data["scaler"]
            self.model = data["model"]
            self.mean_features = data["mean_features"]

    def complate(self, url):

        #Kiểm tra xem url có giao thức http hay https chưa
        if not url.startswith("http") and not url.startswith("https") and url.count(".") > 0:
            url = "http://"+url
        url = url.replace("%20", " ")
        messages = []
        phish_keywords = [
            "login", "signin", "verify", "bank", "account", "update", "confirm",
            "secure", "ebayisapi", "webscr", "wp-admin", "authentication", "validate",
            "password", "credential", "support", "invoice", "billing", "security", "submit"
        ]
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        path = parsed.path or ""
        digits_url = sum(c.isdigit() for c in url)
        digits_host = sum(c.isdigit() for c in hostname)
        words = re.findall(r'[A-Za-z0-9]+', url)
        words_path = re.findall(r'[A-Za-z0-9]+', path)

        nb_hyperlinks = 0
        nb_internal_links = 0
        nb_external_links = 0
        login_form = 0
        submit_email = 0
        iframe = 0
        popup_window = 0
        safe_anchor = 0
        empty_title = 0
        domain_in_title = 0
        dns_record = 0
        google_index = 0
        final_url = url
        nb_redirection = 0

        #Mở web từ url để lấy mã html
        try:
            resp = requests.get(
                url=url,
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
                },
                timeout=10,
                allow_redirects=True
            )

            nb_redirection = len(resp.history) - 1
            final_url = resp.url
            soup = BeautifulSoup(resp.text, "html.parser")

            links = soup.find_all("a", href=True)
            nb_hyperlinks = len(links)

            for a in links:
                href = a["href"].strip()
                # Bỏ qua anchor hoặc mailto
                if href.startswith("#") or href.startswith("mailto:"):
                    continue

                # Parse domain của link
                parsed_href = urlparse(href)
                link_domain = parsed_href.hostname

                # Link nội bộ (cùng domain hoặc không có domain rõ ràng)
                if not link_domain or hostname in link_domain:
                    nb_internal_links += 1
                else:
                    nb_external_links += 1

            # Tính tỉ lệ
            ratio_intHyperlinks = nb_internal_links / nb_hyperlinks if nb_hyperlinks else 0
            ratio_extHyperlinks = nb_external_links / nb_hyperlinks if nb_hyperlinks else 0

            forms = soup.find_all("form")
            for form in forms:
                has_password = bool(form.find("input", {"type": "password"}))
                has_email = bool(form.find("input", {"type": "email"}))
                has_mailto = form.get("action") and "mailto:" in form.get("action")

                if has_password:
                    login_form = 1
                if (has_email and not has_password) or has_mailto:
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

            for a in links:
                href = a["href"].strip().lower()
                text = (a.get_text() or "").strip().lower()

                if not href or href.startswith("#") or href.startswith("javascript:"):
                    continue

                # Nếu text chứa domain thật hoặc trùng một phần href
                if hostname in href or text in href or href in text:
                    safe_anchor += 1

            safe_anchor = (safe_anchor / nb_hyperlinks) * 100 if nb_hyperlinks else 0

            # title checks
            title_tag = soup.find("title")
            if not title_tag or not title_tag.text.strip():
                empty_title = 1
            else:
                title_text = title_tag.text.lower()
                if hostname and hostname.split(".")[0].lower() in title_text:
                    domain_in_title = 1



        except Exception as e:
            return {
                "url": url,
                "status": 0,
                "message": "Đường dẫn không tồn tại\n"+ str(e),
            }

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
        except Exception as e:
            domain_age = int(self.mean_features["domain_age"])
            domain_registration_length = int(self.mean_features["domain_registration_length"])
            messages.append("Lỗi lấy WHOIS: "+ str(e))

        try:
            answers = dns.resolver.resolve(hostname, "A")
            if answers:
                dns_record = 1
        except Exception as e:
            messages.append("Lỗi lấy DNS: "+ str(e))

        try:
            service = build("customsearch", "v1", developerKey="AIzaSyBe_cYARgvW8bXLqrRq4YUe2kHU_pnS1Kk")
            res = service.cse().list(q=f"site:{hostname}", cx="818f7bc45d9ff418b", num=1).execute()
            if "items" in res and len(res["items"]) > 0:
                google_index = 1
        except Exception as e:
            messages.append("Lỗi Google API:"+ str(e))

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
            "nb_percent": url.count("%"),
            "nb_colon": url.count(":"),
            "nb_comma": url.count(","),
            "nb_space": url.count(" "),
            "nb_slash": url.count("/"),
            "nb_www": url.count("www"),
            "nb_com": url.count("com"),
            "http_in_path": path.count("http"),
            "nb_hyperlinks": nb_hyperlinks,
            "ratio_intHyperlinks": ratio_intHyperlinks,
            "ratio_extHyperlinks": ratio_extHyperlinks,
            "https_token": 0 if final_url.startswith("https://") else 1,
            "prefix_suffix": 1 if "-" in hostname else 0,
            "nb_redirection": nb_redirection,
            "longest_words_raw": max(len(w) for w in words) if words else 0,
            "longest_word_path": max(len(w) for w in words_path) if words_path else 0,
            "phish_hints": sum(1 for kw in phish_keywords if kw in url.lower()),
            "tld_in_subdomain": 1 if re.search(r"\.(com|net|org|info|biz)\.", hostname) else 0,
            "shortening_service": 1 if re.search(r"(bit\.ly|goo\.gl|t\.co|tinyurl\.com|ow\.ly|is\.gd|buff\.ly|adf\.ly)", url) else 0,
            "ratio_digits_url": digits_url / len(url) if len(url) else 0,
            "ratio_digits_host": digits_host / len(hostname) if len(hostname) else 0,
            #kết quả html trả về
            "login_form": login_form,
            "submit_email": submit_email,
            "iframe": iframe,
            "popup_window": popup_window,
            "safe_anchor": safe_anchor,
            "empty_title": empty_title,
            "domain_in_title": domain_in_title,
            "domain_age": domain_age,
            "domain_registration_length": domain_registration_length,
            "dns_record": dns_record,
            "google_index": google_index,
        }

        df = pd.DataFrame([features])

        X_scaled = self.scaler.transform(df)
        pred = self.model.predict(X_scaled)[0]
        prob = self.model.predict_proba(X_scaled)[0][1]
        return {
            "url": url,
            "status": 1,
            "final_url": final_url,
            "pred": int(pred),
            "prob": float(prob),
            "features": features,
            "messages": messages
        }
