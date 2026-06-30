const inputText = document.getElementById("inputText");
const outputText = document.getElementById("outputText");

const validateBtn = document.getElementById("validateBtn");
const decodeBtn = document.getElementById("decodeBtn");
const encodeBtn = document.getElementById("encodeBtn");
const clearBtn = document.getElementById("clearBtn");
const copyBtn = document.getElementById("copyBtn");
const downloadBtn = document.getElementById("downloadBtn");

const statusBox = document.getElementById("statusBox");

const charCount = document.getElementById("charCount");
const byteCount = document.getElementById("byteCount");
const urlCount = document.getElementById("urlCount");
const emailCount = document.getElementById("emailCount");
const ipCount = document.getElementById("ipCount");

const threatList = document.getElementById("threatList");


function isBase64(str) {

    if (!str || str.trim() === "")
        return false;

    try {

        const decoded = atob(str);
        return btoa(decoded) === str.replace(/\n|\r/g, "");

    } catch {

        return false;

    }

}


validateBtn.addEventListener("click", () => {

    const input = inputText.value.trim();

    if (input === "") {

        statusBox.innerHTML = "Please enter text.";
        statusBox.className = "status invalid";
        return;

    }

    if (isBase64(input)) {

        statusBox.innerHTML = "✔ Valid Base64 String";
        statusBox.className = "status valid";

    } else {

        statusBox.innerHTML = "✖ Invalid Base64 String";
        statusBox.className = "status invalid";

    }

});


encodeBtn.addEventListener("click", () => {

    const input = inputText.value;

    if (input.trim() === "") {

        alert("Please enter some text.");
        return;

    }

    try {

        const encoded = btoa(input);

        outputText.value = encoded;

        statusBox.innerHTML = "Encoded Successfully";
        statusBox.className = "status valid";

        // Analyze ORIGINAL TEXT
        analyze(input);

    } catch {

        statusBox.innerHTML = "Encoding Failed";
        statusBox.className = "status invalid";

    }

});


decodeBtn.addEventListener("click", () => {

    const input = inputText.value.trim();

    if (!isBase64(input)) {

        statusBox.innerHTML = "Invalid Base64";
        statusBox.className = "status invalid";

        outputText.value = "";

        return;

    }

    try {

        const decoded = atob(input);

        outputText.value = decoded;

        statusBox.innerHTML = "Decoded Successfully";
        statusBox.className = "status valid";

        // Analyze DECODED TEXT
        analyze(decoded);

    } catch {

        statusBox.innerHTML = "Unable to Decode";
        statusBox.className = "status invalid";

    }

});


clearBtn.addEventListener("click", () => {

    inputText.value = "";
    outputText.value = "";

    statusBox.innerHTML = "Waiting for Input...";
    statusBox.className = "status";

    charCount.innerHTML = "0";
    byteCount.innerHTML = "0";
    urlCount.innerHTML = "0";
    emailCount.innerHTML = "0";
    ipCount.innerHTML = "0";

    threatList.innerHTML = "<li>No Analysis Yet</li>";

});


copyBtn.addEventListener("click", async() => {

    if (outputText.value === "") {

        alert("Nothing to Copy");
        return;

    }

    await navigator.clipboard.writeText(outputText.value);

    alert("Copied Successfully");

});


downloadBtn.addEventListener("click", () => {

    if (outputText.value === "") {

        alert("Nothing to Download");
        return;

    }

    const blob = new Blob([outputText.value], {
        type: "text/plain"
    });

    const link = document.createElement("a");

    link.href = URL.createObjectURL(blob);

    link.download = "decoded_output.txt";

    link.click();

});


inputText.addEventListener("input", () => {

    charCount.innerHTML = inputText.value.length;

});


function analyze(text) {

    charCount.innerHTML = text.length;

    byteCount.innerHTML = new Blob([text]).size;

    // URL Detection
    const urls = text.match(/https?:\/\/[^\s]+/gi);
    urlCount.innerHTML = urls ? urls.length : 0;

    // Email Detection
    const emails = text.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/gi);
    emailCount.innerHTML = emails ? emails.length : 0;

    // IPv4 Detection
    const ips = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g);
    ipCount.innerHTML = ips ? ips.length : 0;

    // Call Threat Detection
    detectThreats(text);

}


function detectThreats(text) {

    threatList.innerHTML = "";

    let threats = [];
    let riskScore = 0;

    const rules = [

        {
            regex: /powershell/i,
            message: "PowerShell Command Detected",
            score: 20
        },

        {
            regex: /cmd\.exe/i,
            message: "Command Prompt Detected",
            score: 15
        },

        {
            regex: /eval\s*\(/i,
            message: "JavaScript eval() Detected",
            score: 15
        },

        {
            regex: /<script/i,
            message: "Embedded JavaScript Detected",
            score: 20
        },

        {
            regex: /document\.cookie/i,
            message: "Cookie Theft Attempt",
            score: 20
        },

        {
            regex: /window\.location/i,
            message: "Page Redirect",
            score: 10
        },

        {
            regex: /iframe/i,
            message: "Hidden iFrame Found",
            score: 20
        },

        {
            regex: /wget/i,
            message: "wget Download Command",
            score: 15
        },

        {
            regex: /curl/i,
            message: "curl Download Command",
            score: 15
        },

        {
            regex: /Invoke-WebRequest/i,
            message: "PowerShell Web Request",
            score: 25
        },

        {
            regex: /Invoke-Expression/i,
            message: "PowerShell Code Execution",
            score: 30
        },

        {
            regex: /\bIEX\b/i,
            message: "PowerShell IEX Command",
            score: 30
        },

        {
            regex: /frombase64string/i,
            message: "Nested Base64 Detected",
            score: 20
        },

        {
            regex: /apikey/i,
            message: "API Key Found",
            score: 10
        },

        {
            regex: /token/i,
            message: "Authentication Token",
            score: 10
        },

        {
            regex: /password/i,
            message: "Password Keyword",
            score: 10
        },

        {
            regex: /virus|trojan|worm|ransomware|malware/i,
            message: "Malware Keyword",
            score: 30
        },

        {
            regex: /bitcoin|wallet/i,
            message: "Cryptocurrency Keyword",
            score: 10
        },

        {
            regex: /https?:\/\/[^\s]+/i,
            message: "URL Detected",
            score: 5
        },

        {
            regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/,
            message: "IP Address Found",
            score: 5
        }

    ];

    rules.forEach(rule => {

        if (rule.regex.test(text)) {

            threats.push(rule.message);
            riskScore += rule.score;

        }

    });

    if (threats.length === 0) {

        threatList.innerHTML =
            "<li class='success'>✔ No Suspicious Content Detected</li>";

        return;

    }

    threats.forEach(t => {

        let li = document.createElement("li");

        li.className = "danger-text";

        li.innerHTML = "⚠ " + t;

        threatList.appendChild(li);

    });



    let risk = "Low";
    let color = "lime";

    if (riskScore >= 30) {

        risk = "Medium";
        color = "orange";

    }

    if (riskScore >= 60) {

        risk = "High";
        color = "red";

    }

    if (riskScore >= 90) {

        risk = "Critical";
        color = "crimson";

    }

    let hr = document.createElement("hr");

    threatList.appendChild(hr);

    let score = document.createElement("li");

    score.style.listStyle = "none";
    score.style.marginTop = "10px";
    score.style.fontWeight = "bold";
    score.style.fontSize = "18px";
    score.style.color = color;

    score.innerHTML = "Risk Level : " + risk +
        " (" + riskScore + " points)";

    threatList.appendChild(score);

}