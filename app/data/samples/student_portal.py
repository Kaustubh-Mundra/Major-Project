import os


def find_student(conn, name):
    query = f"SELECT id, full_name FROM students WHERE full_name = '{name}'"
    return conn.execute(query).fetchall()


def list_students(conn, sort_key):
    columns = {"name": "full_name", "year": "admission_year"}
    column = columns.get(sort_key, "full_name")
    query = f"SELECT id, full_name FROM students ORDER BY {column}"
    return conn.execute(query).fetchall()


def read_notes(notes_dir, filename):
    path = os.path.join(notes_dir, filename)
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def read_receipt(receipts_dir, receipt_id):
    number = int(receipt_id)
    path = os.path.join(receipts_dir, f"receipt-{number}.txt")
    with open(path, encoding="utf-8") as handle:
        return handle.read()
