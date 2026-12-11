from fastapi import FastAPI
from store.service import order_summary, dashboard, ship_order, catalog_item

app = FastAPI()

@app.get("/orders/{order_id}")
def order_detail(order_id: int):
    return order_summary(order_id)

@app.get("/dashboard")
def dashboard_view():
    return dashboard()

@app.post("/orders/{order_id}/ship")
def ship(order_id: int):
    return ship_order(order_id)

@app.get("/catalog/{product_id}")
def catalog(product_id: int):
    return catalog_item(product_id)
