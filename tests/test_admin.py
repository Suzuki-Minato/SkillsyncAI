from models.basemodel import Admin


def test_admin_registration_hashes_password(client, db):
    response = client.post("/admin/register", json={
        "name": "Admin",
        "email": "admin@example.com",
        "password": "secure-admin-password",
        "correct_password": "secure-admin-password",
    })
    assert response.status_code == 201
    admin = db.query(Admin).filter(Admin.email == "admin@example.com").first()
    assert admin is not None
    assert admin.password != "secure-admin-password"
    assert admin.password.startswith("$pbkdf2-sha256$")


def test_admin_login_migrates_legacy_plaintext_password(client, db):
    admin = Admin(
        name="Legacy Admin",
        email="legacy-admin@example.com",
        password="legacy-plaintext-password",
    )
    db.add(admin)
    db.commit()

    response = client.post("/admin/login", json={
        "email": "legacy-admin@example.com",
        "password": "legacy-plaintext-password",
    })
    assert response.status_code == 200
    assert response.json()["token_type"] == "bearer"

    db.refresh(admin)
    assert admin.password != "legacy-plaintext-password"
    assert admin.password.startswith("$pbkdf2-sha256$")


def test_admin_login_rejects_invalid_password(client, db):
    db.add(Admin(
        name="Admin",
        email="admin-invalid@example.com",
        password="$pbkdf2-sha256$invalid-hash",
    ))
    db.commit()

    response = client.post("/admin/login", json={
        "email": "admin-invalid@example.com",
        "password": "wrong-password",
    })
    assert response.status_code == 401
