from store.repository import read_order, list_orders, mark_shipped, read_product

def get_order(order_id: int):
    return read_order(order_id)

def order_summary(order_id: int):
    order = get_order(order_id)
    return {"order": order}

def dashboard():
    return list_orders()

def ship_order(order_id: int):
    return mark_shipped(order_id)

def catalog_item(product_id: int):
    return read_product(product_id)
