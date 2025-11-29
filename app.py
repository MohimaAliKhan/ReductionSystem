import streamlit as st
from redaction import RedactionSystem

# Initialize system
system = RedactionSystem()

st.title("🔒 Intelligent Text Redaction System")
st.write("Automatically detect & redact sensitive information.")

# UI mode selector
mode = st.radio("Select Redaction Mode:", ["redact", "mask"])

# User input field
text = st.text_area("Enter text to process:", height=200)

# Process button
if st.button("Process Text"):
    if not text.strip():
        st.warning("Please enter some text.")
    else:
        results = system.process_text(text, mode)

        st.subheader("🔍 Detected Entities")
        if results["entities"]:
            for e in results["entities"]:
                st.write(f"**{e['type']}** → `{e['text']}`  (pos {e['start']}–{e['end']})")
        else:
            st.write("No entities detected.")

        st.subheader("📊 Statistics")
        st.json(results["stats"])

        st.subheader("📝 Redacted Output")
        st.code(results["redacted"], language="text")

        st.subheader("📈 Similarity Score")
        st.write(f"Similarity: **{results['similarity']}%**")

# Optional: file upload
st.markdown("---")
st.subheader("📁 Upload File for Redaction (TXT only)")
uploaded = st.file_uploader("Choose file", type=["txt"])

if uploaded:
    file_text = uploaded.read().decode("utf-8")

    results = system.process_text(file_text, mode)

    st.subheader("📝 Redacted Output from File")
    st.code(results["redacted"], language="text")

    st.download_button(
        "Download Redacted File",
        results["redacted"],
        file_name="redacted_output.txt"
    )
