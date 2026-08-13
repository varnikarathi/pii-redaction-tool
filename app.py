import os
import tempfile
from pathlib import Path

from fastapi import FastAPI, UploadFile, File, BackgroundTasks
from fastapi.responses import FileResponse, HTMLResponse
import uvicorn

# Import the redaction logic from the CLI script
from redact_pii import redact_docx

app = FastAPI(title="PII Redaction Tool")

def cleanup_files(*paths):
    """Cleanup temporary files after the request finishes."""
    for path in paths:
        try:
            if os.path.exists(path):
                os.remove(path)
        except Exception as e:
            print(f"Error cleaning up file {path}: {e}")

@app.get("/", response_class=HTMLResponse)
async def index():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>PII Redaction Tool</title>
        <style>
            body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; max-width: 600px; margin: 40px auto; padding: 20px; background-color: #f4f7f6; color: #333; }
            .container { background-color: #fff; border: 1px solid #ddd; padding: 30px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
            h1 { color: #2c3e50; margin-top: 0; }
            p { color: #555; line-height: 1.5; }
            .file-input-wrapper { margin: 20px 0; }
            .btn { background-color: #3498db; color: white; padding: 12px 20px; border: none; border-radius: 4px; cursor: pointer; font-size: 16px; width: 100%; transition: background-color 0.3s; }
            .btn:hover { background-color: #2980b9; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>PII Redaction Tool</h1>
            <p>Upload a <strong>.docx</strong> file to automatically redact Personally Identifiable Information (PII) such as Names, Emails, Phones, Addresses, SSNs, and Credit Cards.</p>
            <form action="/redact" method="post" enctype="multipart/form-data">
                <div class="file-input-wrapper">
                    <input type="file" name="file" accept=".docx" required style="width: 100%;">
                </div>
                <button type="submit" class="btn">Redact Document</button>
            </form>
        </div>
    </body>
    </html>
    """

@app.post("/redact")
async def redact_file(background_tasks: BackgroundTasks, file: UploadFile = File(...)):
    if not file.filename.endswith(".docx"):
        return {"error": "Only .docx files are supported."}
    
    # Save uploaded file to a temporary location
    with tempfile.NamedTemporaryFile(delete=False, suffix=".docx") as temp_in:
        temp_in.write(await file.read())
        temp_in_path = Path(temp_in.name)

    # Temporary location for the output
    temp_out_path = temp_in_path.with_name(temp_in_path.stem + "_redacted.docx")
    
    try:
        # Run the redaction
        redact_docx(temp_in_path, temp_out_path)
        
        # Add cleanup to background tasks to run after the response is sent
        background_tasks.add_task(cleanup_files, temp_in_path, temp_out_path)
        
        # Return the redacted file
        return FileResponse(
            path=temp_out_path,
            filename=f"redacted_{file.filename}",
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        )
    except Exception as e:
        cleanup_files(temp_in_path, temp_out_path)
        return {"error": f"An error occurred during redaction: {str(e)}"}

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
