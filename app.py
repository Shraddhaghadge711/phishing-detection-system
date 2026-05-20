import gradio as gr
from email_detectors import final_score, url_risk, analyze_sms, analyze_email, analyze_qr, analyze_phone_call

def url_ui(url):
    return str(final_score(url, url_risk(url)))

def sms_ui(sms):
    return str(analyze_sms(sms))

def email_ui(text, sender):
    return str(analyze_email(text, sender))

def qr_ui(file):
    return str(analyze_qr(file.name))

def phone_ui(call_transcript):
    return str(analyze_phone_call(call_transcript))

with gr.TabbedInterface([
    gr.Interface(fn=url_ui, inputs="text", outputs="text", title="URL Analyzer"),
    gr.Interface(fn=sms_ui, inputs="text", outputs="text", title="SMS Detector"),
    gr.Interface(fn=email_ui, inputs=["text","text"], outputs="text", title="Email Scanner"),
    gr.Interface(fn=qr_ui, inputs="file", outputs="text", title="QR Scanner"),
    gr.Interface(fn=phone_ui, inputs="text", outputs="text", title="Phone Call Threat Detector"),
]):
    pass

gr.TabbedInterface.launch()
