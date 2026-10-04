from fastapi import APIRouter, File, UploadFile, Security, HTTPException
from app.api.events import verify_api_key
from app.engines.edm import edm_engine

router = APIRouter(prefix="/edm", tags=["Exact Data Match (EDM)"])

@router.post("/upload", status_code=200)
async def upload_edm_csv(file: UploadFile = File(...), api_key: str = Security(verify_api_key)):
    """
    Upload a structured CSV (e.g. HR records, patient databases).
    The DLP engine will hash the fields and monitor for exact matches.
    """
    if not file.filename.endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only CSV files are supported for EDM.")
        
    try:
        content = await file.read()
        csv_string = content.decode('utf-8')
        
        cells_indexed = edm_engine.load_csv(csv_string)
        
        return {
            "status": "success",
            "message": f"Successfully indexed {cells_indexed} cells from {file.filename}.",
            "indexed_columns": edm_engine.indexed_columns,
            "total_rows": edm_engine.row_count
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to process CSV: {str(e)}")
