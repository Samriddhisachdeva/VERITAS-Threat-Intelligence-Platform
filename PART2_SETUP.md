Put intelligence_engine/ and frontend/ beside main.py.
In main.py add: from intelligence_engine.router import router as intelligence_router
and after app = FastAPI(...):  app.include_router(intelligence_router)
Terminal 1: .venv\Scripts\python.exe -m uvicorn main:app --reload --port 8000
Terminal 2: cd frontend ; npm install ; npm run dev   (then open http://localhost:5173)
