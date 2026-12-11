//! The HTML pages of databricks-sql-go v1.19.0 `auth/oauth/u2m/html_template.go` (the
//! browser callback answers), copied verbatim.

const PAGE_HEAD: &str = r#"<!DOCTYPE html SYSTEM "http://www.thymeleaf.org/dtd/xhtml1-strict-thymeleaf-4.dtd">

<html xmlns="http://www.w3.org/1999/xhtml" xmlns:th="http://www.thymeleaf.org">

<head>
    <title>"#;

const PAGE_AFTER_TITLE: &str = r#"</title>
    <link rel="preconnect" href="https://fonts.gstatic.com" />
    <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:ital,wght@0,400;0,700;1,400&display=swap"
        rel="stylesheet" />

    <style>
        html,
        body {
            height: 100%;
        }

        body {
            font-family: "IBM Plex Sans";
            font-style: normal;
            font-size: 14px;
            margin: 0;
            padding: 0;
            height: 100%;
            width: 100%;
            background: #f5f6f6;
            align-items: center;
        }

        .root-container {
            display: flex;
            height: 100%;
            align-items: center;
            justify-content: center;
        }

        .info-container {
            width: 320px;
            box-shadow: 0px 2px 4px rgba(0, 0, 0, 0.1),
                0px 8px 25px rgba(0, 0, 0, 0.1);
            border-radius: 8px;
            display: flex;
            flex-direction: column;
            padding: 48px;
            background: #fff;
            justify-content: center;
            align-items: center;
            text-align: center;
            gap: 24px;
        }

        .logo {
            display: "block";
            max-width: 140px;
            max-height: 40px;
        }

        .title {
            font-weight: 600;
            font-size: 24px;
            line-height: 28px;
        }

        .content {
            width: 300px;
            font-size: 14px;
        }

        .button {
            display: flex;
            background: #191519;
            align-items: center;
            justify-content: center;
            height: 40px;
            width: 300px;
            border-radius: 4px;
            text-align: center;
            text-decoration: none;
            color: #ffffff !important;
        }
    </style>
</head>

<body>
    <div class="root-container">
        <div class="info-container">
            <img class="logo"
                src="https://www.databricks.com/wp-content/uploads/2022/06/db-nav-logo-stacked-white-desktop.svg" />
            <div class="title">"#;

const PAGE_AFTER_HEADING: &str = r#"</div>
            <div class="content">"#;

const PAGE_AFTER_CONTENT: &str = r#"</div>
"#;

const PAGE_TAIL: &str = r#"        </div>
    </div>
</body>

</html>"#;

/// Go's `html.EscapeString`.
fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '&' => o.push_str("&amp;"),
            '\'' => o.push_str("&#39;"),
            '"' => o.push_str("&#34;"),
            c => o.push(c),
        }
    }
    o
}

/// `renderHTML` (no action link is ever set).
fn render(title: &str, heading: &str, content: &str, code: &str) -> String {
    let mut out = String::new();
    out.push_str(PAGE_HEAD);
    out.push_str(&escape(title));
    out.push_str(PAGE_AFTER_TITLE);
    out.push_str(&escape(heading));
    out.push_str(PAGE_AFTER_HEADING);
    out.push_str(&escape(content));
    out.push_str(PAGE_AFTER_CONTENT);
    if !code.is_empty() {
        out.push_str("            <code>");
        out.push_str(&escape(code));
        out.push_str("</code>\n");
    }
    out.push_str(PAGE_TAIL);
    out
}

/// `infoHTML`.
pub fn info_html(title: &str, content: &str) -> String {
    render("Authentication Success", title, content, "")
}

/// `errorHTML`.
pub fn error_html(msg: &str) -> String {
    render(
        "Authentication Error",
        "Ooops!",
        "Sorry, Databricks could not authenticate to your account due to some server errors. Please try it later.",
        msg,
    )
}
