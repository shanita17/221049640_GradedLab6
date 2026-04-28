const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = 3000;

// ── Validation helpers (all use regex) ──────────────────────────────────────

/**
 * Name rules:
 *  - must not be empty
 *  - must not contain numbers only
 */
function validateName(name) {
  if (!name || name.trim() === "") return false;
  // Fails if the whole string is digits (and nothing else)
  if (/^\d+$/.test(name.trim())) return false;
  return true;
}

/**
 * Password rules:
 *  - at least 10 characters long
 *  - must contain a mix of letters AND numbers
 */
function validatePassword(pw) {
  if (!pw || pw.length < 10) return false;
  const hasLetter = /[a-zA-Z]/.test(pw);
  const hasDigit = /\d/.test(pw);
  return hasLetter && hasDigit;
}

/**
 * ID number rules:
 *  - exactly 12 digits
 *  - may contain dashes (-) between groups of three digits
 *  - must NOT contain dots (.)
 *  - must NOT contain any other characters
 *
 * Valid formats:
 *   123456786544          (12 raw digits)
 *   245-154-873-888       (groups of 3 separated by dashes)
 *   111222333444
 *
 * Invalid:
 *   2457.1543.5676        (dots)
 *   foo123456doo          (letters)
 *   1234-5678:8986        (colon)
 *   102:304:506:658       (colon)
 *   123-456-786           (only 9 digits)
 */
function validateIDNumber(id) {
  if (!id) return false;

  // Reject immediately if dots are present
  if (/\./.test(id)) return false;

  // Strip dashes to count pure digits
  const stripped = id.replace(/-/g, "");

  // After stripping dashes, only digits must remain
  if (!/^\d+$/.test(stripped)) return false;

  // Must be exactly 12 digits
  if (stripped.length !== 12) return false;

  // If dashes exist, they must separate groups of exactly 3 digits:
  // Pattern: \d{3}(-\d{3})*  and total groups × 3 == 12  → 4 groups
  if (id.includes("-")) {
    if (!/^\d{3}(-\d{3})+$/.test(id)) return false;
  }

  return true;
}

// ── Transformation helpers ───────────────────────────────────────────────────

/** Replace every character of the password with '*' */
function maskPassword(pw) {
  return pw.replace(/./g, "*");
}

/** Remove all dashes and dots from the ID before display */
function cleanID(id) {
  return id.replace(/[-\.]/g, "");
}

// ── Request handler ──────────────────────────────────────────────────────────

const server = http.createServer((req, res) => {
  // ── GET / → serve the HTML form ─────────────────────────────────────────
  if (
    req.method === "GET" &&
    (req.url === "/" || req.url === "/protectaccess")
  ) {
    fs.readFile(
      path.join(__dirname, "protectAccess.html"),
      "utf8",
      (err, htmlContent) => {
        if (err) {
          res.writeHead(500);
          return res.end("Error reading form file.");
        }
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end(htmlContent);
      },
    );
    return;
  }

  // ── POST /protectaccess → validate and respond ───────────────────────────
  if (req.method === "POST" && req.url === "/protectaccess") {
    let body = "";

    req.on("data", (chunk) => {
      body += chunk.toString();
    });

    req.on("end", () => {
      // Parse URL-encoded form data
      const params = new URLSearchParams(body);
      const name = params.get("name") || "";
      const pw = params.get("pw") || "";
      const IDnumber = params.get("IDnumber") || "";

      // Run validations
      const nameOK = validateName(name);
      const pwOK = validatePassword(pw);
      const idOK = validateIDNumber(IDnumber);

      const allValid = nameOK && pwOK && idOK;

      // Build display values
      const maskedPW = maskPassword(pw);
      const cleanedID = cleanID(IDnumber);

      const statusText = allValid
        ? "Successful."
        : "Access Denied! Invalid data.";
      const statusColor = allValid ? "green" : "red";
      const detailLine = `${name}, ${maskedPW}, ${cleanedID}`;

      // Append result to accessresults.txt
      const logEntry = `[${new Date().toISOString()}] ${statusText} | ${detailLine}\n`;
      fs.appendFile(
        path.join(__dirname, "accessresults.txt"),
        logEntry,
        () => {},
      );

      // Read both files then build the response page
      fs.readFile(
        path.join(__dirname, "protectaccess.html"),
        "utf8",
        (err1, formHTML) => {
          fs.readFile(
            path.join(__dirname, "accessresults.txt"),
            "utf8",
            (err2, resultsText) => {
              const formSection = err1
                ? "<p>Form file unavailable.</p>"
                : formHTML;
              const resultsSection = err2
                ? "<p>Results file unavailable.</p>"
                : `<pre style="background:#f4f4f4;padding:10px;border:1px solid #ccc;">${resultsText}</pre>`;

              const responsePage = `<!DOCTYPE html>
                                    <html lang="en">
                                    <head>
                                    <meta charset="UTF-8">
                                    <title>Access Result</title>
                                    <style>
                                        body { font-family: Arial, sans-serif; margin: 30px; }
                                        h1   { font-size: 1.8em; }
                                        .result-section, .form-section, .log-section {
                                        margin-top: 30px;
                                        padding: 15px;
                                        border: 1px solid #ccc;
                                        border-radius: 6px;
                                        background: #fafafa;
                                        }
                                        h2 { color: #333; }
                                        a  { display:inline-block; margin-top:15px; color:#4a90d9; }
                                    </style>
                                    </head>
                                    <body>

                                    <!-- ── Validation Result ── -->
                                    <div class="result-section">
                                        <h1 style="color: ${statusColor};">${statusText}</h1>
                                        <p>${detailLine}</p>
                                    </div>

                                    <!-- ── Original HTML Form (read from protectaccess.html) ── -->
                                    <div class="form-section">
                                        <h2>Registration Form</h2>
                                        ${formSection}
                                    </div>

                                    <!-- ── Log File Contents (read from accessresults.txt) ── -->
                                    <div class="log-section">
                                        <h2>Access Results Log</h2>
                                        ${resultsSection}
                                    </div>

                                    <a href="/">&#8592; Submit another</a>

                                    </body>
                                    </html>`;

              res.writeHead(200, { "Content-Type": "text/html" });
              res.end(responsePage);
            },
          );
        },
      );
    });

    return;
  }

  // ── Serve static CSS files ────────────────────────────────────────────────
  if (req.url.endsWith(".css")) {
    fs.readFile(path.join(__dirname, req.url), "utf8", (err, cssContent) => {
      if (err) {
        res.writeHead(404);
        return res.end("CSS file not found.");
      }
      res.writeHead(200, { "Content-Type": "text/css" });
      res.end(cssContent);
    });
    return;
  }

  // ── 404 for everything else ───────────────────────────────────────────────
  res.writeHead(404);
  res.end("Not found.");
});

server.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
  console.log("Open your browser and navigate to the URL above.");
});
