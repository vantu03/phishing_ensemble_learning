from flask import Flask, render_template, request, jsonify
from model import Model

app = Flask(__name__)

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/complate", methods=["POST"])
def complate():
    m = Model()
    url = request.form.get("url")
    result = m.complate(url)
    return jsonify(result)

if __name__ == "__main__":
    app.run(debug=True)
