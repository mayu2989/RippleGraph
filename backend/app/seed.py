from app.database import query

COMPONENTS = [
    ("gateway", "API Gateway", "gateway"),
    ("auth", "Auth Service", "service"),
    ("order", "Order Service", "service"),
    ("payment", "Payment Service", "service"),
    ("notification", "Notification Service", "service"),
    ("users_db", "User Database", "database"),
    ("orders_db", "Order Database", "database"),
    ("redis", "Redis Cache", "cache"),
    ("stripe", "Stripe API", "external"),
]

DEPENDENCIES = [
    ("gateway", "auth"),
    ("gateway", "order"),
    ("order", "payment"),
    ("order", "auth"),
    ("order", "orders_db"),
    ("order", "notification"),
    ("auth", "users_db"),
    ("auth", "redis"),
    ("payment", "stripe"),
]


def seed_database():

    for id, name, type in COMPONENTS:
        query("""
            MERGE (c:Component {id: $id})
            SET c.name = $name,
                c.type = $type
        """, {
            "id": id,
            "name": name,
            "type": type
        })

    for source, target in DEPENDENCIES:
        query("""
            MATCH (a:Component {id: $source})
            MATCH (b:Component {id: $target})
            MERGE (a)-[:DEPENDS_ON]->(b)
        """, {
            "source": source,
            "target": target
        })

    print("Architecture seeded successfully")


if __name__ == "__main__":
    seed_database()