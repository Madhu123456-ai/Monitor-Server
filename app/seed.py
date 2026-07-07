from app import db
from app.models import Client, Server, User


def seed_defaults():
    if User.query.filter_by(username="admin").first():
        return

    admin = User(username="admin", role="admin")
    admin.set_password("admin123")
    db.session.add(admin)

    client_user = User(username="client1", role="client")
    client_user.set_password("client123")
    db.session.add(client_user)
    db.session.flush()

    client = Client(user_id=client_user.id, name="Demo Client", email="client@example.com")
    db.session.add(client)
    db.session.flush()

    local_server = Server(
        client_id=client.id,
        name="AWS Monitor Server",
        hostname="ip-172-31-11-154",
        ip_address="172.31.11.154",
        use_local=True,
        ssh_user="ubuntu",
    )
    db.session.add(local_server)
    db.session.commit()
