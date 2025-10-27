document.addEventListener("DOMContentLoaded", () => {
    // Lấy các phần tử cần dùng
    const form = document.getElementById("check-form");
    const input = document.getElementById("url");
    const loading = document.getElementById("loading");
    const resultBox = document.getElementById("result-box");
    const resultContent = document.getElementById("result-content");

    // Sự kiện khi bấm nút "Kiểm tra"
    form.addEventListener("submit", (e) => {
        e.preventDefault();
        const url = input.value.trim();
        if (!url) return;

        // Ẩn kết quả cũ và form, hiện loading
        resultBox.classList.add("hidden");
        resultContent.replaceChildren();
        loading.classList.remove("hidden");
        form.classList.add("hidden");

        // Gửi yêu cầu đến Flask
        const xhr = new XMLHttpRequest();
        xhr.open("POST", "/complate", true);

        xhr.onload = function() {
            loading.classList.add("hidden");
            form.classList.remove("hidden");

            if (xhr.status === 200) {
                let data;
                try {
                    data = JSON.parse(xhr.responseText);
                } catch (err) {
                    alert("Không thể đọc dữ liệu từ server!");
                    return;
                }

                resultContent.replaceChildren();

                if (data.status === 1) {
                    renderResult(data);
                } else {
                    const errText = document.createElement("p");
                    errText.textContent = data.message || "Lỗi không xác định.";
                    errText.className = "text-red-600 font-semibold";
                    resultContent.appendChild(errText);
                    resultBox.classList.remove("hidden");
                }
            } else {
                alert("Lỗi: " + xhr.status);
            }
        };

        xhr.onerror = () => {
            loading.classList.add("hidden");
            form.classList.remove("hidden");
            alert("Không thể kết nối tới server!");
        };

        // Gửi URL
        const formData = new FormData();
        formData.append("url", url);
        xhr.send(formData);
    });

    // ===== Hàm hiển thị kết quả =====
    function renderResult(data) {
        resultContent.replaceChildren();

        // URL và thông tin cơ bản
        addLine("URL kiểm tra:", data.url);
        addLine("URL cuối cùng:", data.final_url);

        // Kết quả dự đoán
        const predDiv = document.createElement("div");
        predDiv.className = "flex items-center mt-3 space-x-2";

        const icon = createHeroicon(data.pred === 1 ? "exclamation-triangle" : "shield-check");
        icon.classList.add(data.pred === 1 ? "text-red-600" : "text-green-600");
        predDiv.appendChild(icon);

        const text = document.createElement("span");
        text.textContent = data.pred === 1 ? "Trang có thể là giả mạo" : "Trang web an toàn";
        text.className = data.pred === 1 ? "text-red-600 font-semibold" : "text-green-600 font-semibold";
        predDiv.appendChild(text);

        resultContent.appendChild(predDiv);

        addLine("Xác suất (phishing):", (data.prob * 100).toFixed(2) + "%");

        const hr = document.createElement("hr");
        hr.className = "my-3";
        resultContent.appendChild(hr);

        // Đặc trưng phân tích
        const featuresTitle = document.createElement("h3");
        featuresTitle.textContent = "Đặc trưng phân tích:";
        featuresTitle.className = "text-indigo-600 font-semibold mt-3";
        resultContent.appendChild(featuresTitle);

        const ul = document.createElement("ul");
        ul.className = "list-disc list-inside text-sm text-gray-700 mt-2";

        for (const [key, value] of Object.entries(data.features)) {
            const li = document.createElement("li");
            li.textContent = `${key}: ${value}`;
            if (typeof value === "number" && value === 1 && key !== "dns_record" && key !== "google_index") {
                li.classList.add("text-red-500", "font-semibold");
            }
            ul.appendChild(li);
        }

        resultContent.appendChild(ul);

        // Thông báo / cảnh báo
        if (data.messages && data.messages.length > 0) {
            const hr2 = document.createElement("hr");
            hr2.className = "my-3";
            resultContent.appendChild(hr2);

            const msgTitle = document.createElement("h3");
            msgTitle.textContent = "Thông báo / Cảnh báo:";
            msgTitle.className = "text-indigo-600 font-semibold mt-2";
            resultContent.appendChild(msgTitle);

            const msgList = document.createElement("ul");
            msgList.className = "list-disc list-inside text-sm text-gray-700 mt-1";

            data.messages.forEach((msg) => {
                const li = document.createElement("li");
                li.textContent = msg;
                msgList.appendChild(li);
            });

            resultContent.appendChild(msgList);
        }

        resultBox.classList.remove("hidden");
    }

    // ===== Hàm thêm dòng key - value đơn giản =====
    function addLine(label, value) {
        const div = document.createElement("div");
        div.className = "flex items-center mt-1";

        const span1 = document.createElement("span");
        span1.textContent = label;
        span1.className = "font-semibold mr-2";
        div.appendChild(span1);

        const span2 = document.createElement("span");
        span2.textContent = value;
        div.appendChild(span2);

        resultContent.appendChild(div);
    }

    // ===== Hàm tạo icon Heroicons (Tailwind) =====
    function createHeroicon(name) {
        const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        svg.setAttribute("xmlns", "http://www.w3.org/2000/svg");
        svg.setAttribute("fill", "none");
        svg.setAttribute("viewBox", "0 0 24 24");
        svg.setAttribute("stroke-width", "1.5");
        svg.setAttribute("stroke", "currentColor");
        svg.classList.add("w-6", "h-6");

        const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
        path.setAttribute("stroke-linecap", "round");
        path.setAttribute("stroke-linejoin", "round");

        // Các icon Heroicons phổ biến
        if (name === "exclamation-triangle") {
            // Icon cảnh báo
            path.setAttribute(
                "d",
                "M10.29 3.86a1 1 0 011.42 0l8.42 8.42a1 1 0 010 1.42l-8.42 8.42a1 1 0 01-1.42 0L1.86 13.7a1 1 0 010-1.42l8.43-8.42z M12 9v2m0 4h.01"
            );
        } else if (name === "shield-check") {
            // Icon an toàn
            path.setAttribute(
                "d",
                "M12 3l8.485 3.515A2 2 0 0122 8.38V12a10 10 0 11-20 0V8.38a2 2 0 011.515-1.865L12 3zm0 0v9m0 0l3-3m-3 3l-3-3"
            );
        } else {
            // Icon mặc định (hình tròn)
            path.setAttribute("d", "M12 12h.01");
        }

        svg.appendChild(path);
        return svg;
    }
});
