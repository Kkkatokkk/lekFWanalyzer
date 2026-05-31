import os
from dotenv import load_dotenv
import copy
import logging

logger = logging.getLogger("lekfw.database")

try:
    from motor.motor_asyncio import AsyncIOMotorClient  # type: ignore
except ModuleNotFoundError:  # pragma: no cover
    AsyncIOMotorClient = None

load_dotenv()

_mongo_uri = os.getenv("MONGODB_URI")

db = None
if AsyncIOMotorClient is not None:
    # Если URI не задан — используем локальный Mongo по умолчанию.
    client_kwargs = {
        "serverSelectionTimeoutMS": 3000,
        "connectTimeoutMS": 3000,
        "socketTimeoutMS": 3000,
    }
    client = (
        AsyncIOMotorClient(_mongo_uri, **client_kwargs)
        if _mongo_uri
        else AsyncIOMotorClient(**client_kwargs)
    )
    db = client.firewall_db

async def save_analysis(result) -> bool:
    # В проде лучше логировать, но здесь важно не ронять API из‑за Mongo.
    if db is None:
        return False

    try:
        # Motor/PyMongo может добавить _id прямо в переданный dict.
        # Сохраняем копию, чтобы не ломать JSON-ответ FastAPI.
        document = copy.deepcopy(result)
        await db.analyses.insert_one(document)
        return True
    except Exception as e:  # pragma: no cover
        logger.warning("Mongo insert failed: %s: %s", type(e).__name__, e)
        return False