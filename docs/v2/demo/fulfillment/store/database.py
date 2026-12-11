from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

engine = create_engine("sqlite:///fulfillment.db")
SessionFactory = sessionmaker(bind=engine)
