"""Create the Supabase sample schema and seed it with synthetic data."""
import random
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal

from faker import Faker
from sqlalchemy import MetaData, Table, text
from sqlalchemy.dialects.postgresql import insert as pg_insert

from db import create_admin_database_engine
EMPLOYEE_COUNT = 1000
PROJECT_COUNT = 30
SALES_COUNT = 1000

fake = Faker("en_IN")
fake.seed_instance(42)
rng = random.Random(42)

departments = [
    (1, "Engineering", "Bengaluru"),
    (2, "Sales", "Mumbai"),
    (3, "HR", "Mumbai"),
    (4, "Finance", "Delhi"),
    (5, "Legal", "Delhi"),
    (6, "Operations", "Pune"),
    (7, "Marketing", "Hyderabad"),
    (8, "Customer Support", "Chennai"),
]
active_department_ids = (1, 2, 3, 4, 7, 8)
job_titles = [
    "Software Engineer",
    "Senior Engineer",
    "Engineering Manager",
    "Account Executive",
    "Sales Manager",
    "HR Specialist",
    "Recruiter",
    "Financial Analyst",
    "Marketing Specialist",
    "Support Representative",
]
product_catalog = [
    ("Analytics", "Software", 80000),
    ("Consulting", "Services", 120000),
    ("Platform", "Software", 150000),
    ("Support", "Support", 50000),
    ("Training", "Training", 30000),
    ("Data Warehouse", "Software", 110000),
    ("Automation", "Software", 95000),
    ("Migration Service", "Services", 140000),
    ("Forecasting", "Software", 85000),
    ("Security Review", "Services", 70000),
]
products = [name for name, _, _ in product_catalog]

employees = [
    (
        employee_id,
        fake.name(),
        rng.choice(active_department_ids),
        rng.choice(job_titles),
        rng.randrange(45000, 220001, 1000),
        fake.date_between(start_date="-10y", end_date="today"),
    )
    for employee_id in range(1, EMPLOYEE_COUNT + 1)
]

projects = [
    (
        project_id,
        fake.catch_phrase(),
        rng.choice(active_department_ids),
        rng.choice(["Planning", "In Progress", "Completed", "On Hold"]),
        rng.randrange(100000, 5000001, 10000),
    )
    for project_id in range(1, PROJECT_COUNT + 1)
]

employee_projects = [
    (
        assignment_id,
        employee_id,
        project_id,
        fake.date_between(start_date="-5y", end_date="today"),
        rng.choice([10, 15, 20, 25, 30, 35, 40]),
    )
    for assignment_id, (employee_id, project_id) in enumerate(
        (
            (employee_id, project_id)
            for employee_id in range(1, EMPLOYEE_COUNT + 1)
            for project_id in rng.sample(range(1, PROJECT_COUNT + 1), 2)
        ),
        start=1,
    )
]

sales = [
    (
        sale_id,
        rng.randint(1, EMPLOYEE_COUNT),
        fake.company(),
        rng.choice(products),
        rng.randrange(1000, 250001, 500),
        fake.date_between(start_date="-3y", end_date="today"),
    )
    for sale_id in range(1, SALES_COUNT + 1)
]

customer_names = list(dict.fromkeys(sale[2] for sale in sales))
customer_id_by_name = {
    name: customer_id for customer_id, name in enumerate(customer_names, start=1)
}
customer_industries = [
    "Technology",
    "Healthcare",
    "Finance",
    "Retail",
    "Manufacturing",
    "Education",
]
city_states = [
    ("Bengaluru", "Karnataka"),
    ("Mumbai", "Maharashtra"),
    ("Delhi", "Delhi"),
    ("Pune", "Maharashtra"),
    ("Hyderabad", "Telangana"),
    ("Chennai", "Tamil Nadu"),
    ("Jaipur", "Rajasthan"),
    ("Kolkata", "West Bengal"),
]
customers = [
    (
        customer_id,
        name,
        rng.choice(customer_industries),
        *rng.choice(city_states),
        fake.date_between(start_date="-8y", end_date="today"),
    )
    for customer_id, name in enumerate(customer_names, start=1)
]

product_id_by_name = {
    name: product_id
    for product_id, (name, _, _) in enumerate(product_catalog, start=1)
}
products_data = [
    (product_id, name, category, price)
    for product_id, (name, category, price) in enumerate(product_catalog, start=1)
]

orders = [
    (
        sale_id,
        customer_id_by_name[sale[2]],
        sale[1],
        sale[5],
        "Completed",
    )
    for sale_id, sale in enumerate(sales, start=1)
]
order_items = [
    (
        sale_id,
        sale_id,
        product_id_by_name[sale[3]],
        1,
        sale[4],
    )
    for sale_id, sale in enumerate(sales, start=1)
]

salary_history = []
salary_history_id = 1
salary_change_date = date.today() - timedelta(days=30)
for employee_id, _, _, _, salary, hire_date in employees:
    if hire_date < salary_change_date:
        salary_history.append(
            (salary_history_id, employee_id, hire_date, max(1, int(salary * 0.85)))
        )
        salary_history_id += 1
        salary_history.append(
            (salary_history_id, employee_id, salary_change_date, salary)
        )
    else:
        salary_history.append((salary_history_id, employee_id, hire_date, salary))
    salary_history_id += 1

milestone_names = ["Requirements", "Design", "Implementation", "Launch"]
project_milestones = [
    (
        milestone_id,
        project_id,
        milestone_name,
        fake.date_between(start_date="-1y", end_date="+2y"),
        rng.choice(["Not Started", "In Progress", "Completed"]),
    )
    for milestone_id, (project_id, milestone_name) in enumerate(
        (
            (project_id, milestone_name)
            for project_id in range(1, PROJECT_COUNT + 1)
            for milestone_name in milestone_names
        ),
        start=1,
    )
]

schema_statements = (
    """
    CREATE TABLE IF NOT EXISTS departments (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        name TEXT NOT NULL,
        location TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS employees (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        name TEXT NOT NULL,
        department_id INTEGER NOT NULL REFERENCES departments(id),
        job_title TEXT,
        salary INTEGER,
        hire_date DATE NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS projects (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        name TEXT NOT NULL,
        department_id INTEGER NOT NULL REFERENCES departments(id),
        status TEXT NOT NULL,
        budget INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS employee_projects (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        employee_id INTEGER NOT NULL REFERENCES employees(id),
        project_id INTEGER NOT NULL REFERENCES projects(id),
        assigned_date DATE NOT NULL,
        hours_per_week INTEGER NOT NULL,
        UNIQUE (employee_id, project_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sales (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        employee_id INTEGER NOT NULL REFERENCES employees(id),
        customer TEXT NOT NULL,
        product TEXT NOT NULL,
        amount INTEGER NOT NULL,
        sale_date DATE NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS customers (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        name TEXT NOT NULL,
        industry TEXT NOT NULL,
        city TEXT NOT NULL,
        state TEXT NOT NULL,
        created_at DATE NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS products (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        category TEXT NOT NULL,
        list_price INTEGER NOT NULL CHECK (list_price >= 0)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS orders (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        customer_id INTEGER NOT NULL REFERENCES customers(id),
        employee_id INTEGER NOT NULL REFERENCES employees(id),
        order_date DATE NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('Pending', 'Completed', 'Cancelled'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS order_items (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        order_id INTEGER NOT NULL REFERENCES orders(id),
        product_id INTEGER NOT NULL REFERENCES products(id),
        quantity INTEGER NOT NULL CHECK (quantity > 0),
        unit_price INTEGER NOT NULL CHECK (unit_price >= 0),
        UNIQUE (order_id, product_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS salary_history (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        employee_id INTEGER NOT NULL REFERENCES employees(id),
        effective_date DATE NOT NULL,
        salary INTEGER NOT NULL CHECK (salary > 0),
        UNIQUE (employee_id, effective_date)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS project_milestones (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        project_id INTEGER NOT NULL REFERENCES projects(id),
        name TEXT NOT NULL,
        due_date DATE NOT NULL,
        status TEXT NOT NULL
            CHECK (status IN ('Not Started', 'In Progress', 'Completed'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS office_locations (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        city TEXT NOT NULL,
        state TEXT NOT NULL,
        country TEXT NOT NULL DEFAULT 'India',
        timezone TEXT NOT NULL DEFAULT 'Asia/Kolkata'
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS employee_location_history (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        employee_id INTEGER NOT NULL REFERENCES employees(id),
        location_id INTEGER NOT NULL REFERENCES office_locations(id),
        start_date DATE NOT NULL,
        end_date DATE,
        CHECK (end_date IS NULL OR end_date >= start_date),
        UNIQUE (employee_id, location_id, start_date)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS performance_reviews (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        employee_id INTEGER NOT NULL REFERENCES employees(id),
        reviewer_id INTEGER NOT NULL REFERENCES employees(id),
        review_period_start DATE NOT NULL,
        review_period_end DATE NOT NULL,
        review_date DATE NOT NULL,
        rating NUMERIC(2,1) NOT NULL CHECK (rating BETWEEN 1.0 AND 5.0),
        comments TEXT,
        CHECK (review_period_end >= review_period_start),
        CHECK (review_date >= review_period_end),
        CHECK (reviewer_id <> employee_id),
        UNIQUE (employee_id, review_period_start, review_period_end)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS leave_requests (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        employee_id INTEGER NOT NULL REFERENCES employees(id),
        leave_type TEXT NOT NULL
            CHECK (leave_type IN ('Annual', 'Sick', 'Personal', 'Parental', 'Unpaid')),
        start_date DATE NOT NULL,
        end_date DATE NOT NULL,
        requested_days NUMERIC(4,1) NOT NULL CHECK (requested_days > 0),
        status TEXT NOT NULL DEFAULT 'Pending'
            CHECK (status IN ('Pending', 'Approved', 'Rejected', 'Cancelled')),
        requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CHECK (end_date >= start_date)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS training_courses (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        category TEXT NOT NULL,
        duration_hours NUMERIC(6,1) NOT NULL CHECK (duration_hours > 0),
        is_required BOOLEAN NOT NULL DEFAULT FALSE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS employee_training (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        employee_id INTEGER NOT NULL REFERENCES employees(id),
        course_id INTEGER NOT NULL REFERENCES training_courses(id),
        enrolled_on DATE NOT NULL,
        completed_on DATE,
        status TEXT NOT NULL DEFAULT 'Enrolled'
            CHECK (status IN ('Enrolled', 'In Progress', 'Completed', 'Cancelled')),
        score NUMERIC(5,2) CHECK (score BETWEEN 0 AND 100),
        CHECK (completed_on IS NULL OR completed_on >= enrolled_on),
        UNIQUE (employee_id, course_id, enrolled_on)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS vendors (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        contact_name TEXT,
        email TEXT,
        phone TEXT,
        city TEXT,
        state TEXT,
        country TEXT NOT NULL DEFAULT 'India',
        active BOOLEAN NOT NULL DEFAULT TRUE,
        created_at DATE NOT NULL DEFAULT CURRENT_DATE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS purchase_orders (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        vendor_id INTEGER NOT NULL REFERENCES vendors(id),
        created_by_employee_id INTEGER NOT NULL REFERENCES employees(id),
        order_date DATE NOT NULL,
        expected_delivery_date DATE,
        status TEXT NOT NULL DEFAULT 'Draft'
            CHECK (status IN ('Draft', 'Submitted', 'Approved', 'Partially Received',
                              'Received', 'Cancelled')),
        CHECK (
            expected_delivery_date IS NULL
            OR expected_delivery_date >= order_date
        )
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS purchase_order_items (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        purchase_order_id INTEGER NOT NULL REFERENCES purchase_orders(id),
        product_id INTEGER NOT NULL REFERENCES products(id),
        quantity INTEGER NOT NULL CHECK (quantity > 0),
        unit_cost NUMERIC(12,2) NOT NULL CHECK (unit_cost >= 0),
        UNIQUE (purchase_order_id, product_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS vendor_invoices (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        vendor_id INTEGER NOT NULL REFERENCES vendors(id),
        purchase_order_id INTEGER NOT NULL REFERENCES purchase_orders(id),
        invoice_number TEXT NOT NULL UNIQUE,
        invoice_date DATE NOT NULL,
        due_date DATE NOT NULL,
        total_amount NUMERIC(14,2) NOT NULL CHECK (total_amount >= 0),
        status TEXT NOT NULL DEFAULT 'Received'
            CHECK (status IN ('Received', 'Partially Paid', 'Paid', 'Overdue', 'Cancelled')),
        CHECK (due_date >= invoice_date)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS vendor_payments (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        invoice_id INTEGER NOT NULL REFERENCES vendor_invoices(id),
        payment_date DATE NOT NULL,
        amount NUMERIC(14,2) NOT NULL CHECK (amount > 0),
        payment_method TEXT NOT NULL
            CHECK (payment_method IN ('Bank Transfer', 'Credit Card', 'Cheque', 'Cash')),
        status TEXT NOT NULL DEFAULT 'Completed'
            CHECK (status IN ('Pending', 'Completed', 'Failed', 'Refunded')),
        reference TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS support_tickets (
        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        customer_id INTEGER NOT NULL REFERENCES customers(id),
        assigned_employee_id INTEGER REFERENCES employees(id),
        subject TEXT NOT NULL,
        description TEXT,
        priority TEXT NOT NULL DEFAULT 'Medium'
            CHECK (priority IN ('Low', 'Medium', 'High', 'Urgent')),
        status TEXT NOT NULL DEFAULT 'Open'
            CHECK (status IN ('Open', 'In Progress', 'Waiting on Customer',
                              'Resolved', 'Closed')),
        channel TEXT NOT NULL DEFAULT 'Email'
            CHECK (channel IN ('Email', 'Phone', 'Web', 'In Person')),
        opened_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        closed_at TIMESTAMPTZ,
        CHECK (closed_at IS NULL OR closed_at >= opened_at)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_employees_department_id ON employees(department_id)",
    "CREATE INDEX IF NOT EXISTS idx_projects_department_id ON projects(department_id)",
    "CREATE INDEX IF NOT EXISTS idx_employee_projects_employee_id ON employee_projects(employee_id)",
    "CREATE INDEX IF NOT EXISTS idx_employee_projects_project_id ON employee_projects(project_id)",
    "CREATE INDEX IF NOT EXISTS idx_sales_employee_id ON sales(employee_id)",
    "CREATE INDEX IF NOT EXISTS idx_orders_customer_id ON orders(customer_id)",
    "CREATE INDEX IF NOT EXISTS idx_orders_employee_id ON orders(employee_id)",
    "CREATE INDEX IF NOT EXISTS idx_order_items_order_id ON order_items(order_id)",
    "CREATE INDEX IF NOT EXISTS idx_order_items_product_id ON order_items(product_id)",
    "CREATE INDEX IF NOT EXISTS idx_salary_history_employee_id ON salary_history(employee_id)",
    "CREATE INDEX IF NOT EXISTS idx_project_milestones_project_id ON project_milestones(project_id)",
    "CREATE INDEX IF NOT EXISTS idx_employee_location_history_employee ON employee_location_history(employee_id)",
    "CREATE INDEX IF NOT EXISTS idx_employee_location_history_location ON employee_location_history(location_id)",
    "CREATE INDEX IF NOT EXISTS idx_performance_reviews_employee ON performance_reviews(employee_id)",
    "CREATE INDEX IF NOT EXISTS idx_performance_reviews_reviewer ON performance_reviews(reviewer_id)",
    "CREATE INDEX IF NOT EXISTS idx_leave_requests_employee_dates ON leave_requests(employee_id, start_date)",
    "CREATE INDEX IF NOT EXISTS idx_employee_training_employee ON employee_training(employee_id)",
    "CREATE INDEX IF NOT EXISTS idx_employee_training_course ON employee_training(course_id)",
    "CREATE INDEX IF NOT EXISTS idx_purchase_orders_vendor ON purchase_orders(vendor_id)",
    "CREATE INDEX IF NOT EXISTS idx_purchase_orders_employee ON purchase_orders(created_by_employee_id)",
    "CREATE INDEX IF NOT EXISTS idx_purchase_order_items_product ON purchase_order_items(product_id)",
    "CREATE INDEX IF NOT EXISTS idx_vendor_invoices_purchase_order ON vendor_invoices(purchase_order_id)",
    "CREATE INDEX IF NOT EXISTS idx_vendor_payments_invoice ON vendor_payments(invoice_id)",
    "CREATE INDEX IF NOT EXISTS idx_support_tickets_customer ON support_tickets(customer_id)",
    "CREATE INDEX IF NOT EXISTS idx_support_tickets_assigned_employee ON support_tickets(assigned_employee_id)",
    "CREATE INDEX IF NOT EXISTS idx_support_tickets_status ON support_tickets(status)",
    "ALTER TABLE departments ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE employees ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE projects ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE employee_projects ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE sales ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE customers ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE products ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE orders ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE order_items ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE salary_history ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE project_milestones ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE office_locations ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE employee_location_history ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE performance_reviews ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE leave_requests ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE training_courses ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE employee_training ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE vendors ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE purchase_orders ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE purchase_order_items ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE vendor_invoices ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE vendor_payments ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE support_tickets ENABLE ROW LEVEL SECURITY",
)


def as_records(columns, rows):
    return [dict(zip(columns, row)) for row in rows]


def build_extended_seed_data(connection):
    seed_fake = Faker("en_IN")
    seed_fake.seed_instance(4242)
    seed_rng = random.Random(4242)
    today = date.today()
    now_utc = datetime.combine(today, time(18, 0), tzinfo=timezone.utc)

    locations = [
        (1, "Bengaluru HQ", "Bengaluru", "Karnataka", "India", "Asia/Kolkata"),
        (2, "Mumbai Office", "Mumbai", "Maharashtra", "India", "Asia/Kolkata"),
        (3, "Delhi Office", "Delhi", "Delhi", "India", "Asia/Kolkata"),
        (4, "Pune Office", "Pune", "Maharashtra", "India", "Asia/Kolkata"),
        (5, "Hyderabad Office", "Hyderabad", "Telangana", "India", "Asia/Kolkata"),
        (6, "Chennai Office", "Chennai", "Tamil Nadu", "India", "Asia/Kolkata"),
        (7, "Jaipur Office", "Jaipur", "Rajasthan", "India", "Asia/Kolkata"),
        (8, "Kolkata Office", "Kolkata", "West Bengal", "India", "Asia/Kolkata"),
    ]
    location_id_by_city = {row[2]: row[0] for row in locations}
    office_ids = [row[0] for row in locations]

    employees = connection.execute(
        text(
            """
            SELECT e.id, e.hire_date, d.location
            FROM public.employees e
            JOIN public.departments d ON d.id = e.department_id
            ORDER BY e.id
            """
        )
    ).mappings().all()
    employee_ids = [row["id"] for row in employees]
    if not employee_ids:
        raise RuntimeError("Cannot seed related data before employees exist.")

    employee_locations = []
    location_history_id = 1
    history_cutoff = today - timedelta(days=180)
    for employee in employees:
        employee_id = employee["id"]
        hire_date = employee["hire_date"]
        current_location_id = location_id_by_city.get(
            employee["location"], seed_rng.choice(office_ids)
        )
        if employee_id % 4 == 0 and hire_date < history_cutoff:
            previous_location_id = seed_rng.choice(
                [location_id for location_id in office_ids
                 if location_id != current_location_id]
            )
            employee_locations.append(
                (
                    location_history_id,
                    employee_id,
                    previous_location_id,
                    hire_date,
                    history_cutoff,
                )
            )
            location_history_id += 1
            current_start_date = history_cutoff + timedelta(days=1)
        else:
            current_start_date = hire_date
        employee_locations.append(
            (
                location_history_id,
                employee_id,
                current_location_id,
                current_start_date,
                None,
            )
        )
        location_history_id += 1

    reviews = []
    review_id = 1
    for employee_index, employee_id in enumerate(employee_ids):
        reviewer_id = employee_ids[(employee_index + 1) % len(employee_ids)]
        for review_year in (today.year - 2, today.year - 1):
            period_end = date(review_year, 12, 31)
            reviews.append(
                (
                    review_id,
                    employee_id,
                    reviewer_id,
                    date(review_year, 1, 1),
                    period_end,
                    min(date(review_year + 1, 1, 15), today),
                    Decimal(str(seed_rng.choice((3.0, 3.5, 4.0, 4.5, 5.0)))),
                    seed_fake.sentence(nb_words=10),
                )
            )
            review_id += 1

    leave_types = ("Annual", "Sick", "Personal", "Parental", "Unpaid")
    leave_statuses = ("Approved", "Approved", "Approved", "Pending", "Rejected", "Cancelled")
    leave_requests = []
    for request_id in range(1, 1201):
        start_date = today - timedelta(days=seed_rng.randint(1, 730))
        leave_length = seed_rng.randint(1, 5)
        requested_at_date = start_date - timedelta(days=seed_rng.randint(1, 30))
        requested_at = datetime.combine(
            requested_at_date,
            time(seed_rng.randint(8, 17), 0),
            tzinfo=timezone.utc,
        )
        leave_requests.append(
            (
                request_id,
                seed_rng.choice(employee_ids),
                seed_rng.choice(leave_types),
                start_date,
                start_date + timedelta(days=leave_length - 1),
                Decimal(leave_length),
                seed_rng.choice(leave_statuses),
                requested_at,
            )
        )

    course_catalog = [
        ("Information Security Basics", "Compliance", 4, True),
        ("Workplace Safety", "Compliance", 3, True),
        ("Data Privacy", "Compliance", 5, True),
        ("Leadership Essentials", "Leadership", 8, False),
        ("Project Management", "Professional Skills", 12, False),
        ("Business Communication", "Professional Skills", 6, False),
        ("Advanced SQL", "Technical", 10, False),
        ("Python for Analytics", "Technical", 14, False),
        ("Cloud Fundamentals", "Technical", 8, False),
        ("Customer Success", "Sales and Support", 6, False),
        ("Negotiation Skills", "Sales and Support", 5, False),
        ("Financial Controls", "Finance", 7, False),
    ]
    courses = [
        (course_id, name, category, Decimal(duration), is_required)
        for course_id, (name, category, duration, is_required)
        in enumerate(course_catalog, start=1)
    ]
    course_ids = [row[0] for row in courses]
    training = []
    training_id = 1
    for employee_id in employee_ids:
        course_count = 3 if employee_id % 2 == 0 else 2
        for course_id in seed_rng.sample(course_ids, course_count):
            enrolled_on = today - timedelta(days=seed_rng.randint(30, 1200))
            status = seed_rng.choice(
                ("Completed", "Completed", "Completed", "In Progress", "Enrolled", "Cancelled")
            )
            completed_on = None
            score = None
            if status == "Completed":
                completed_on = min(
                    today, enrolled_on + timedelta(days=seed_rng.randint(7, 90))
                )
                score = Decimal(seed_rng.randint(65, 100))
            training.append(
                (
                    training_id,
                    employee_id,
                    course_id,
                    enrolled_on,
                    completed_on,
                    status,
                    score,
                )
            )
            training_id += 1

    vendor_cities = [
        ("Bengaluru", "Karnataka"),
        ("Mumbai", "Maharashtra"),
        ("Delhi", "Delhi"),
        ("Pune", "Maharashtra"),
        ("Hyderabad", "Telangana"),
        ("Chennai", "Tamil Nadu"),
        ("Jaipur", "Rajasthan"),
        ("Kolkata", "West Bengal"),
    ]
    vendors = []
    for vendor_id in range(1, 41):
        city, state = seed_rng.choice(vendor_cities)
        vendors.append(
            (
                vendor_id,
                f"{seed_fake.company()} Vendor {vendor_id:02d}",
                seed_fake.name(),
                f"vendor{vendor_id:02d}@example.com",
                f"+91-{seed_rng.randint(7000000000, 9999999999)}",
                city,
                state,
                "India",
                vendor_id % 9 != 0,
                today - timedelta(days=seed_rng.randint(180, 2500)),
            )
        )

    product_rows = connection.execute(
        text("SELECT id, list_price FROM public.products ORDER BY id")
    ).all()
    if not product_rows:
        raise RuntimeError("Cannot seed purchasing data before products exist.")
    purchase_orders = []
    purchase_order_items = []
    purchase_order_totals = {}
    purchase_order_vendor_ids = {}
    purchase_order_dates = {}
    item_id = 1
    for purchase_order_id in range(1, 501):
        vendor_id = seed_rng.randint(1, len(vendors))
        order_date = today - timedelta(days=seed_rng.randint(14, 1095))
        purchase_order_dates[purchase_order_id] = order_date
        purchase_order_vendor_ids[purchase_order_id] = vendor_id
        purchase_orders.append(
            (
                purchase_order_id,
                vendor_id,
                seed_rng.choice(employee_ids),
                order_date,
                order_date + timedelta(days=seed_rng.randint(7, 45)),
                seed_rng.choice(
                    ("Submitted", "Approved", "Partially Received", "Received", "Cancelled")
                ),
            )
        )
        item_count = 3 if purchase_order_id % 4 == 0 else 2
        order_total = Decimal("0.00")
        for product_id, list_price in seed_rng.sample(product_rows, item_count):
            quantity = seed_rng.randint(1, 12)
            unit_cost = (
                Decimal(list_price)
                * Decimal(seed_rng.randint(65, 110))
                / Decimal(100)
            ).quantize(Decimal("0.01"))
            purchase_order_items.append(
                (item_id, purchase_order_id, product_id, quantity, unit_cost)
            )
            item_id += 1
            order_total += unit_cost * quantity
        purchase_order_totals[purchase_order_id] = order_total.quantize(
            Decimal("0.01")
        )

    invoices = []
    payments = []
    payment_id = 1
    payment_methods = ("Bank Transfer", "Credit Card", "Cheque", "Cash")
    for purchase_order_id in range(1, 501):
        invoice_date = purchase_order_dates[purchase_order_id] + timedelta(
            days=seed_rng.randint(1, 10)
        )
        due_date = invoice_date + timedelta(days=30)
        invoice_status = seed_rng.choice(
            ("Paid", "Paid", "Partially Paid", "Overdue", "Received")
        )
        invoice_total = purchase_order_totals[purchase_order_id]
        invoices.append(
            (
                purchase_order_id,
                purchase_order_vendor_ids[purchase_order_id],
                purchase_order_id,
                f"V{purchase_order_vendor_ids[purchase_order_id]:03d}-{purchase_order_id:06d}",
                invoice_date,
                due_date,
                invoice_total,
                invoice_status,
            )
        )
        if invoice_status in ("Paid", "Partially Paid"):
            payment_amount = invoice_total
            if invoice_status == "Partially Paid":
                payment_amount = (invoice_total / Decimal(2)).quantize(
                    Decimal("0.01")
                )
            payment_date = min(
                today, invoice_date + timedelta(days=seed_rng.randint(1, 30))
            )
            payments.append(
                (
                    payment_id,
                    purchase_order_id,
                    payment_date,
                    payment_amount,
                    seed_rng.choice(payment_methods),
                    "Completed",
                    f"PAY-{purchase_order_id:06d}",
                )
            )
            payment_id += 1

    ticket_subjects = (
        "Unable to access account",
        "Question about recent order",
        "Request to update company details",
        "Product configuration assistance",
        "Invoice clarification",
        "Service availability question",
    )
    ticket_statuses = (
        "Open",
        "In Progress",
        "Waiting on Customer",
        "Resolved",
        "Closed",
    )
    channel_names = ("Email", "Phone", "Web", "In Person")
    customer_ids = connection.execute(
        text("SELECT id FROM public.customers ORDER BY id")
    ).scalars().all()
    if not customer_ids:
        raise RuntimeError("Cannot seed support tickets before customers exist.")
    support_tickets = []
    for ticket_id in range(1, 601):
        opened_at = now_utc - timedelta(
            days=seed_rng.randint(1, 730), hours=seed_rng.randint(0, 23)
        )
        ticket_status = seed_rng.choice(ticket_statuses)
        closed_at = None
        if ticket_status in ("Resolved", "Closed"):
            closed_at = min(
                now_utc, opened_at + timedelta(hours=seed_rng.randint(1, 240))
            )
        assigned_employee_id = (
            seed_rng.choice(employee_ids) if ticket_id % 5 != 0 else None
        )
        support_tickets.append(
            (
                ticket_id,
                seed_rng.choice(customer_ids),
                assigned_employee_id,
                seed_rng.choice(ticket_subjects),
                seed_fake.paragraph(nb_sentences=2),
                seed_rng.choice(("Low", "Medium", "High", "Urgent")),
                ticket_status,
                seed_rng.choice(channel_names),
                opened_at,
                closed_at,
            )
        )

    return {
        "office_locations": (
            ("id", "name", "city", "state", "country", "timezone"),
            locations,
        ),
        "employee_location_history": (
            ("id", "employee_id", "location_id", "start_date", "end_date"),
            employee_locations,
        ),
        "performance_reviews": (
            (
                "id", "employee_id", "reviewer_id", "review_period_start",
                "review_period_end", "review_date", "rating", "comments",
            ),
            reviews,
        ),
        "leave_requests": (
            (
                "id", "employee_id", "leave_type", "start_date", "end_date",
                "requested_days", "status", "requested_at",
            ),
            leave_requests,
        ),
        "training_courses": (
            ("id", "name", "category", "duration_hours", "is_required"),
            courses,
        ),
        "employee_training": (
            (
                "id", "employee_id", "course_id", "enrolled_on", "completed_on",
                "status", "score",
            ),
            training,
        ),
        "vendors": (
            (
                "id", "name", "contact_name", "email", "phone", "city", "state",
                "country", "active", "created_at",
            ),
            vendors,
        ),
        "purchase_orders": (
            (
                "id", "vendor_id", "created_by_employee_id", "order_date",
                "expected_delivery_date", "status",
            ),
            purchase_orders,
        ),
        "purchase_order_items": (
            ("id", "purchase_order_id", "product_id", "quantity", "unit_cost"),
            purchase_order_items,
        ),
        "vendor_invoices": (
            (
                "id", "vendor_id", "purchase_order_id", "invoice_number",
                "invoice_date", "due_date", "total_amount", "status",
            ),
            invoices,
        ),
        "vendor_payments": (
            (
                "id", "invoice_id", "payment_date", "amount", "payment_method",
                "status", "reference",
            ),
            payments,
        ),
        "support_tickets": (
            (
                "id", "customer_id", "assigned_employee_id", "subject",
                "description", "priority", "status", "channel", "opened_at",
                "closed_at",
            ),
            support_tickets,
        ),
    }


insert_statements = (
    (
        "departments",
        ("id", "name", "location"),
        departments,
    ),
    (
        "employees",
        ("id", "name", "department_id", "job_title", "salary", "hire_date"),
        employees,
    ),
    (
        "projects",
        ("id", "name", "department_id", "status", "budget"),
        projects,
    ),
    (
        "employee_projects",
        ("id", "employee_id", "project_id", "assigned_date", "hours_per_week"),
        employee_projects,
    ),
    (
        "sales",
        ("id", "employee_id", "customer", "product", "amount", "sale_date"),
        sales,
    ),
    (
        "customers",
        ("id", "name", "industry", "city", "state", "created_at"),
        customers,
    ),
    (
        "products",
        ("id", "name", "category", "list_price"),
        products_data,
    ),
    (
        "orders",
        ("id", "customer_id", "employee_id", "order_date", "status"),
        orders,
    ),
    (
        "order_items",
        ("id", "order_id", "product_id", "quantity", "unit_price"),
        order_items,
    ),
    (
        "salary_history",
        ("id", "employee_id", "effective_date", "salary"),
        salary_history,
    ),
    (
        "project_milestones",
        ("id", "project_id", "name", "due_date", "status"),
        project_milestones,
    ),
)

engine = create_admin_database_engine()
_host = str(engine.url.host or "")
_user = str(engine.url.username or "")
_ref = _user.split(".", 1)[1] if "." in _user else ""
_masked_host = (_host[:3] + "***." + _host.rsplit(".", 1)[-1]) if "." in _host else "***"
_masked_ref = (_ref[:4] + "***" + _ref[-2:]) if len(_ref) > 6 else "***"
print(f"Target DB: host={_masked_host}, project_ref={_masked_ref}, db={engine.url.database}")
if input("Type CONFIRM to proceed: ").strip() != "CONFIRM":
    raise SystemExit("Aborted: CONFIRM not entered.")
try:
    with engine.begin() as connection:
        for statement in schema_statements:
            connection.execute(text(statement))

        metadata = MetaData()
        for table_name, columns, rows in insert_statements:
            table = Table(table_name, metadata, autoload_with=connection)
            for start in range(0, len(rows), 500):
                records = as_records(columns, rows[start : start + 500])
                statement = pg_insert(table).values(records).on_conflict_do_nothing()
                connection.execute(statement)
            connection.execute(
                text(
                    f"""
                    SELECT setval(
                        pg_get_serial_sequence('public.{table_name}', 'id'),
                        COALESCE(MAX(id), 1),
                        MAX(id) IS NOT NULL
                    )
                    FROM public.{table_name}
                    """
                )
            )

        actual_sales = connection.execute(
            text(
                """
                SELECT id, employee_id, customer, product, amount, sale_date
                FROM public.sales
                ORDER BY id
                """
            )
        ).mappings().all()
        customer_id_by_name = {
            name: customer_id
            for customer_id, name in connection.execute(
                text("SELECT id, name FROM public.customers ORDER BY id")
            )
        }
        product_id_by_name = {
            name: product_id
            for product_id, name in connection.execute(
                text("SELECT id, name FROM public.products ORDER BY id")
            )
        }
        order_records = [
            {
                "id": sale["id"],
                "customer_id": customer_id_by_name[sale["customer"]],
                "employee_id": sale["employee_id"],
                "order_date": sale["sale_date"],
                "status": "Completed",
            }
            for sale in actual_sales
        ]
        order_item_records = [
            {
                "id": sale["id"],
                "order_id": sale["id"],
                "product_id": product_id_by_name[sale["product"]],
                "quantity": 1,
                "unit_price": sale["amount"],
            }
            for sale in actual_sales
        ]
        for table_name, records, update_columns in (
            (
                "orders",
                order_records,
                ("customer_id", "employee_id", "order_date", "status"),
            ),
            (
                "order_items",
                order_item_records,
                ("order_id", "product_id", "quantity", "unit_price"),
            ),
        ):
            table = Table(table_name, metadata, autoload_with=connection)
            for start in range(0, len(records), 500):
                statement = pg_insert(table).values(records[start : start + 500])
                statement = statement.on_conflict_do_update(
                    index_elements=["id"],
                    set_={
                        column: statement.excluded[column]
                        for column in update_columns
                    },
                )
                connection.execute(statement)

        extended_insert_statements = build_extended_seed_data(connection)
        for table_name, (columns, rows) in extended_insert_statements.items():
            table = Table(table_name, metadata, autoload_with=connection)
            for start in range(0, len(rows), 500):
                records = as_records(columns, rows[start : start + 500])
                statement = pg_insert(table).values(records).on_conflict_do_nothing()
                connection.execute(statement)
            connection.execute(
                text(
                    f"""
                    SELECT setval(
                        pg_get_serial_sequence('public.{table_name}', 'id'),
                        COALESCE(MAX(id), 1),
                        MAX(id) IS NOT NULL
                    )
                    FROM public.{table_name}
                    """
                )
            )

        row_counts = {
            table_name: connection.execute(
                text(f"SELECT COUNT(*) FROM public.{table_name}")
            ).scalar_one()
            for table_name, *_ in insert_statements
        }
        row_counts.update(
            {
                table_name: connection.execute(
                    text(f"SELECT COUNT(*) FROM public.{table_name}")
                ).scalar_one()
                for table_name in extended_insert_statements
            }
        )
finally:
    engine.dispose()

print(f"Supabase sample row counts: {row_counts} (total {sum(row_counts.values())})")
