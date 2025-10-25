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
        self.feature_names = None

    def load_data(self):
        # Đọc dữ liệu
        df = pd.read_csv("dataset_phishing.csv")
        df["status"] = df["status"].map({"legitimate": 0, "phishing": 1})

        # Loại bỏ các cột không phải đặc trưng
        drop_cols = ["url", "status"]
        features = [col for col in df.columns if col not in drop_cols]

        # Chia dữ liệu thành X (đặc trưng) và y (nhãn)
        X = df[features]
        y = df["status"]
        self.feature_names = X.columns.tolist()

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

        # Huấn luyện
        ensemble.fit(X_train, y_train)
        self.model = ensemble

        with open("phishing_training.pkl", "wb") as f:
            data = {
                "model": self.model,
                "scaler": self.scaler,
                "features": self.feature_names,
            }
            pickle.dump(data, f)

        return ensemble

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
