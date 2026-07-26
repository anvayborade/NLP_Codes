import re
import streamlit as st


# -------------------------------------------------
# PAGE CONFIGURATION
# -------------------------------------------------

st.set_page_config(
    page_title="Spam and Phishing Checker",
    page_icon="🛡️",
    layout="centered"
)


# -------------------------------------------------
# SUSPICIOUS KEYWORDS
# -------------------------------------------------

suspicious_keywords = {
    # Urgency-related words
    "urgent": 2,
    "immediately": 2,
    "act now": 2,
    "limited time": 2,
    "final warning": 3,
    "account suspended": 3,
    "account blocked": 3,

    # Prize and offer-related words
    "you have won": 3,
    "winner": 2,
    "free gift": 2,
    "claim your prize": 3,
    "lottery": 3,
    "congratulations": 1,

    # Banking and credential-related words
    "verify your account": 3,
    "bank account": 2,
    "credit card": 2,
    "debit card": 2,
    "enter your password": 3,
    "share your password": 4,
    "share your otp": 4,
    "enter your otp": 4,
    "cvv": 4,
    "pin number": 4,

    # Suspicious link-related words
    "click here": 2,
    "click the link": 2,
    "login now": 3,
    "verify now": 3,
    "update your details": 3,
}


# Common URL-shortening websites
shortened_url_domains = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly"
]


# -------------------------------------------------
# URL EXTRACTION FUNCTION
# -------------------------------------------------

def extract_urls(message):
    """
    Extract all URLs present in the message.
    """

    url_pattern = r"https?://[^\s]+|www\.[^\s]+"

    return re.findall(url_pattern, message, flags=re.IGNORECASE)


# -------------------------------------------------
# MESSAGE ANALYSIS FUNCTION
# -------------------------------------------------

def analyze_message(message):
    """
    Analyse the message using simple rules and
    return its risk score, level and reasons.
    """

    score = 0
    reasons = []

    lower_message = message.lower()

    # 1. Check suspicious keywords
    for keyword, weight in suspicious_keywords.items():

        if keyword in lower_message:
            score += weight
            reasons.append(
                f'Suspicious phrase detected: "{keyword}"'
            )

    # 2. Extract and examine URLs
    urls = extract_urls(message)

    if urls:
        score += 1
        reasons.append(
            f"{len(urls)} link(s) detected in the message"
        )

        for url in urls:
            for domain in shortened_url_domains:

                if domain in url.lower():
                    score += 3
                    reasons.append(
                        f"Shortened or suspicious URL detected: {url}"
                    )
                    break

    # 3. Check for OTP, password, PIN or CVV request
    private_information_pattern = (
        r"\b(otp|password|pin|cvv|bank details|"
        r"card number|account number)\b"
    )

    if re.search(
        private_information_pattern,
        lower_message
    ):
        score += 3
        reasons.append(
            "The message mentions sensitive personal or banking information"
        )

    # 4. Check excessive exclamation marks
    exclamation_count = message.count("!")

    if exclamation_count >= 3:
        score += 2
        reasons.append(
            "Excessive use of exclamation marks detected"
        )

    # 5. Check excessive capital letters
    alphabetic_characters = [
        character
        for character in message
        if character.isalpha()
    ]

    uppercase_characters = [
        character
        for character in alphabetic_characters
        if character.isupper()
    ]

    if len(alphabetic_characters) >= 10:

        uppercase_ratio = (
            len(uppercase_characters)
            / len(alphabetic_characters)
        )

        if uppercase_ratio > 0.40:
            score += 2
            reasons.append(
                "The message contains excessive capital letters"
            )

    # 6. Check suspicious money-related language
    money_pattern = (
        r"\b(send money|transfer money|payment required|"
        r"pay immediately|processing fee)\b"
    )

    if re.search(money_pattern, lower_message):
        score += 3
        reasons.append(
            "The message requests an urgent payment or money transfer"
        )

    # Decide risk level
    if score <= 2:
        risk_level = "Low Risk"

    elif score <= 6:
        risk_level = "Medium Risk"

    else:
        risk_level = "High Risk"

    # Convert score into a percentage-like display
    risk_percentage = min(score * 10, 100)

    return {
        "score": score,
        "percentage": risk_percentage,
        "risk_level": risk_level,
        "reasons": reasons,
        "urls": urls
    }


# -------------------------------------------------
# STREAMLIT USER INTERFACE
# -------------------------------------------------

st.title("🛡️ Spam and Phishing Message Checker")

st.write(
    """
    Enter an email, SMS or online message below.
    The application will check it for common spam and phishing patterns.
    """
)

message = st.text_area(
    "Enter the message:",
    height=220,
    placeholder=(
        "Example: URGENT! Your bank account has been blocked. "
        "Click here and enter your OTP immediately."
    )
)


# Analyse button
if st.button("Analyse Message", type="primary"):

    if message.strip() == "":
        st.warning("Please enter a message before analysing.")

    else:
        result = analyze_message(message)

        st.divider()

        st.subheader("Analysis Result")

        # Display risk level
        if result["risk_level"] == "Low Risk":
            st.success("✅ Low Risk")

        elif result["risk_level"] == "Medium Risk":
            st.warning("⚠️ Medium Risk")

        else:
            st.error("🚨 High Risk")

        # Display score
        st.metric(
            label="Risk Score",
            value=f'{result["percentage"]}%'
        )

        st.progress(result["percentage"] / 100)

        # Display reasons
        st.subheader("Reasons")

        if result["reasons"]:

            for reason in result["reasons"]:
                st.write(f"• {reason}")

        else:
            st.write(
                "No common spam or phishing patterns were detected."
            )

        # Display URLs
        if result["urls"]:

            st.subheader("Links Found")

            for url in result["urls"]:
                st.code(url)

        # Recommendation
        st.subheader("Recommendation")

        if result["risk_level"] == "High Risk":

            st.error(
                """
                Do not click any links, download attachments, make payments,
                or share your password, OTP, PIN or bank details.
                """
            )

        elif result["risk_level"] == "Medium Risk":

            st.warning(
                """
                Verify the sender before responding or clicking any link.
                Do not provide personal information unless the sender is genuine.
                """
            )

        else:

            st.info(
                """
                The message appears relatively safe based on the available rules.
                However, always verify unknown senders and links.
                """
            )


st.divider()

st.caption(
    "This application uses simple rule-based analysis and regular expressions. "
    "It cannot guarantee whether a message is completely safe or malicious."
)