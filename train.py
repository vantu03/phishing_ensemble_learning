import pandas as pd
import pickle
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, VotingClassifier
from sklearn.metrics import accuracy_score, classification_report

class Train:
    def __init__(self):
        self.scaler = StandardScaler()
        self.model = None
        self.mean_features = None

    def load_data(self):
        # Đọc dữ liệu
        df = pd.read_csv("dataset_phishing.csv")

        #Sử lý dữ liệu thành dạng số
        df["status"] = df["status"].map({"legitimate": 0, "phishing": 1})

        #Chọn đặc trưng cho huấn luyện
        features = [
            "length_url",
            "length_hostname",
            "nb_dots",
            "nb_hyphens",
            "nb_at",
            "nb_qm",
            "nb_and",
            "nb_or",
            "nb_eq",
            "nb_percent",
            "nb_colon",
            "nb_comma",
            "nb_space",
            "nb_slash",
            "nb_www",
            "nb_com",
            "http_in_path",
            "nb_hyperlinks",
            "ratio_intHyperlinks",
            "ratio_extHyperlinks",
            "https_token",
            "prefix_suffix",
            "nb_redirection",
            "longest_words_raw",
            "longest_word_path",
            "phish_hints",
            "tld_in_subdomain",
            "shortening_service",
            #
            "ratio_digits_url",
            "ratio_digits_host",
            #
            "login_form",
            "submit_email",
            "iframe",
            "popup_window",
            "safe_anchor",
            "empty_title",
            "domain_in_title",
            #
            "domain_age",
            "domain_registration_length",
            "dns_record",
            "google_index"
        ]

        # Chia dữ liệu thành X (đặc trưng) và y (nhãn)
        X = df[features]
        y = df["status"]

        self.mean_features = df[features].mean().to_dict()

        print(f"Tổng số đặc trưng được sử dụng: {len(features)}")
        return X, y

    def preprocess(self, X, y):
        # Chuẩn hóa dữ liệu
        X_scaled = self.scaler.fit_transform(X)

        # Chia train/test
        X_train, X_test, y_train, y_test = train_test_split(
            X_scaled, y, test_size=0.3, random_state=42, stratify=y
        )
        return X_train, X_test, y_train, y_test

    def train_model(self, X_train, y_train):
        # Khởi tạo các mô hình
        log_reg = LogisticRegression(max_iter=1000)
        rf = RandomForestClassifier(n_estimators=200, random_state=42)
        gb = GradientBoostingClassifier()

        # Ensemble Voting
        ensemble = VotingClassifier(estimators=[
            ("lr", log_reg),
            ("rf", rf),
            ("gb", gb)
        ], voting="soft")

        models = {
            "Logistic Regression": log_reg,
            "Random Forest": rf,
            "Gradient Boosting": gb
        }

        for name, model in models.items():
            model.fit(X_train, y_train)
            y_pred = model.predict(X_test)
            acc = accuracy_score(y_test, y_pred)
            print(f"{name}: {acc:.4f}")

        # Huấn luyện
        ensemble.fit(X_train, y_train)
        self.model = ensemble

        with open("phishing_training.pkl", "wb") as f:
            data = {
                "model": self.model,
                "scaler": self.scaler,
                "mean_features": self.mean_features,
            }
            pickle.dump(data, f)

    def evaluate(self, X_test, y_test):
        y_pred = self.model.predict(X_test)
        print("Độ chính xác:", accuracy_score(y_test, y_pred))
        print(classification_report(y_test, y_pred))

if __name__ == "__main__":
    trainer = Train()
    X, y = trainer.load_data()
    X_train, X_test, y_train, y_test = trainer.preprocess(X, y)
    trainer.train_model(X_train, y_train)
    trainer.evaluate(X_test, y_test)
