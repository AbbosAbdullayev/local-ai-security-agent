def get_user(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))  # SAFE
    return cursor.fetchall()
