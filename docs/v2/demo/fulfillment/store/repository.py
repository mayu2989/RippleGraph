from store.models import Order, Product
from store.database import SessionFactory

def read_order(order_id: int):
    with SessionFactory() as session:
        return session.query(Order).filter(Order.id == order_id).first()

def list_orders():
    with SessionFactory() as session:
        return session.query(Order).all()

def mark_shipped(order_id: int):
    with SessionFactory.begin() as session:
        session.query(Order).filter(Order.id == order_id).update({Order.status: "shipped"})

def read_product(product_id: int):
    with SessionFactory() as session:
        return session.query(Product).filter(Product.id == product_id).first()
