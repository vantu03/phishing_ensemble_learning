from flask import Flask, render_template, request, jsonify
from model import Model

app = Flask(__name__)
model = Model()

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/complate", methods=["POST"])
def complate():
    url = request.form.get("url")
    result = model.complate(url)
    return jsonify(result)

if __name__ == "__main__":
    app.run(debug=True)
