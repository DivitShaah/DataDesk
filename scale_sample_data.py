"""Expand the synthetic dataset to 100,000 rows in large fact/history tables."""
import random
from datetime import date, timedelta
from decimal import Decimal

from faker import Faker
from sqlalchemy import MetaData, Table, text
from sqlalchemy.dialects.postgresql import insert as pg_insert

from db import create_admin_database_engine

BATCH_SIZE = 1000
SOFT_DATABASE_LIMIT_BYTES = 460_000_000
TARGETS = {
    "employees": 10_000,
    "projects": 2_000,
    "customers": 10_000,
    "employee_projects": 100_000,
    "sales": 100_000,
    "orders": 100_000,
    "order_items": 100_000,
    "salary_history": 100_000,
    "project_milestones": 100_000,
    "office_locations": 8,
    "employee_location_history": 100_000,
    "performance_reviews": 100_000,
    "leave_requests": 100_000,
    "training_courses": 12,
    "employee_training": 100_000,
    "vendors": 40,
    "purchase_orders": 99_375,
    "purchase_order_items": 100_000,
    "vendor_invoices": 99_375,
    "vendor_payments": 100_000,
    "support_tickets": 100_000,
}

ACTIVE_DEPARTMENT_IDS = (1, 2, 3, 4, 7, 8)
JOB_TITLES = (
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
)
CITY_STATES = (
    ("Bengaluru", "Karnataka"),
    ("Mumbai", "Maharashtra"),
    ("Delhi", "Delhi"),
    ("Pune", "Maharashtra"),
    ("Hyderabad", "Telangana"),
    ("Chennai", "Tamil Nadu"),
    ("Jaipur", "Rajasthan"),
    ("Kolkata", "West Bengal"),
)


def table_count(connection, table_name):
    return connection.execute(
        text(f"SELECT COUNT(*) FROM public.{table_name}")
    ).scalar_one()


def table_max_id(connection, table_name):
    return connection.execute(
        text(f"SELECT COALESCE(MAX(id), 0) FROM public.{table_name}")
    ).scalar_one()


def chunks(rows, size=BATCH_SIZE):
    batch = []
    for row in rows:
        batch.append(row)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch


def insert_values(connection, table_name, columns, rows):
    table = Table(table_name, MetaData(), autoload_with=connection)
    for batch in chunks(rows):
        statement = pg_insert(table).values(
            [dict(zip(columns, row)) for row in batch]
        ).on_conflict_do_nothing()
        connection.execute(statement)


def reset_identity_sequence(connection, table_name):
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


def check_storage(engine, operation):
    with engine.connect() as connection:
        used_bytes = connection.execute(
            text("SELECT pg_database_size(current_database())")
        ).scalar_one()
    used_mb = used_bytes / 1_000_000
    print(f"{operation}: database uses {used_mb:.1f} MB")
    if used_bytes > SOFT_DATABASE_LIMIT_BYTES:
        raise RuntimeError(
            "Stopped after this batch because database usage passed the "
            "460 MB safety cutoff. The Supabase Free database limit is "
            "500 MB; upgrade or reduce targets before continuing."
        )


def ensure_tables(engine):
    required = set(TARGETS)
    with engine.connect() as connection:
        present = {
            name
            for name in required
            if connection.execute(
                text("SELECT to_regclass(:name)"),
                {"name": f"public.{name}"},
            ).scalar_one()
            is not None
        }
    missing = sorted(required - present)
    if missing:
        raise RuntimeError(
            "Run create_db.py and the table-creation SQL first; missing tables: "
            + ", ".join(missing)
        )


def fill_python_table(engine, table_name, columns, target, row_builder):
    with engine.begin() as connection:
        current_count = table_count(connection, table_name)
        if current_count >= target:
            print(f"{table_name}: already has {current_count:,} rows")
            return
        start_id = table_max_id(connection, table_name) + 1
        needed = target - current_count
        insert_values(
            connection,
            table_name,
            columns,
            row_builder(connection, start_id, needed),
        )
        actual_count = table_count(connection, table_name)
        if actual_count != target:
            raise RuntimeError(
                f"{table_name}: expected {target:,} rows, found {actual_count:,}"
            )
        reset_identity_sequence(connection, table_name)
    check_storage(engine, table_name)


def fill_sql_table(engine, table_name, target, statement, params=None):
    with engine.begin() as connection:
        current_count = table_count(connection, table_name)
        if current_count >= target:
            print(f"{table_name}: already has {current_count:,} rows")
            return
        start_id = table_max_id(connection, table_name) + 1
        values = {"start_id": start_id, "needed": target - current_count}
        if params:
            values.update(params)
        connection.execute(text(statement), values)
        actual_count = table_count(connection, table_name)
        if actual_count != target:
            raise RuntimeError(
                f"{table_name}: expected {target:,} rows, found {actual_count:,}"
            )
        reset_identity_sequence(connection, table_name)
    check_storage(engine, table_name)


def add_dimension_rows(engine):
    today = date.today()

    def build_employees(connection, start_id, needed):
        fake = Faker("en_IN")
        fake.seed_instance(8101)
        rng = random.Random(8101)
        return [
            (
                start_id + offset,
                fake.name(),
                rng.choice(ACTIVE_DEPARTMENT_IDS),
                rng.choice(JOB_TITLES),
                rng.randrange(45_000, 220_001, 1_000),
                fake.date_between(
                    start_date=today - timedelta(days=3650),
                    end_date=today - timedelta(days=365),
                ),
            )
            for offset in range(needed)
        ]

    fill_python_table(
        engine,
        "employees",
        ("id", "name", "department_id", "job_title", "salary", "hire_date"),
        TARGETS["employees"],
        build_employees,
    )

    def build_projects(connection, start_id, needed):
        fake = Faker("en_IN")
        fake.seed_instance(8102)
        rng = random.Random(8102)
        return [
            (
                start_id + offset,
                fake.catch_phrase(),
                rng.choice(ACTIVE_DEPARTMENT_IDS),
                rng.choice(("Planning", "In Progress", "Completed", "On Hold")),
                rng.randrange(100_000, 5_000_001, 10_000),
            )
            for offset in range(needed)
        ]

    fill_python_table(
        engine,
        "projects",
        ("id", "name", "department_id", "status", "budget"),
        TARGETS["projects"],
        build_projects,
    )

    def build_customers(connection, start_id, needed):
        fake = Faker("en_IN")
        fake.seed_instance(8103)
        rng = random.Random(8103)
        industries = (
            "Technology",
            "Healthcare",
            "Finance",
            "Retail",
            "Manufacturing",
            "Education",
        )
        return [
            (
                customer_id,
                f"{fake.company()} Customer {customer_id:06d}",
                rng.choice(industries),
                *rng.choice(CITY_STATES),
                fake.date_between(
                    start_date=today - timedelta(days=3650),
                    end_date=today,
                ),
            )
            for customer_id in range(start_id, start_id + needed)
        ]

    fill_python_table(
        engine,
        "customers",
        ("id", "name", "industry", "city", "state", "created_at"),
        TARGETS["customers"],
        build_customers,
    )


def require_contiguous_ids(connection, table_name):
    minimum, maximum, count = connection.execute(
        text(f"SELECT MIN(id), MAX(id), COUNT(*) FROM public.{table_name}")
    ).one()
    if minimum != 1 or maximum != count:
        raise RuntimeError(
            f"{table_name} IDs must be contiguous from 1 before bulk generation."
        )
    return count


def fill_employee_projects(engine):
    statement = """
        WITH candidates AS (
            SELECT
                g.n,
                (g.n % :employee_count)::INTEGER + 1 AS employee_id,
                (
                    (
                        g.n / :employee_count
                        + (g.n % :employee_count) * 7
                    ) % :project_count
                )::INTEGER + 1 AS project_id
            FROM generate_series(0, :candidate_count - 1) AS g(n)
        ),
        available AS (
            SELECT c.n, c.employee_id, c.project_id
            FROM candidates c
            WHERE NOT EXISTS (
                SELECT 1
                FROM public.employee_projects ep
                WHERE ep.employee_id = c.employee_id
                  AND ep.project_id = c.project_id
            )
            ORDER BY c.n
            LIMIT :needed
        ),
        numbered AS (
            SELECT
                ROW_NUMBER() OVER (ORDER BY n) AS row_number,
                n,
                employee_id,
                project_id
            FROM available
        )
        INSERT INTO public.employee_projects
            (id, employee_id, project_id, assigned_date, hours_per_week)
        SELECT
            :start_id + row_number - 1,
            employee_id,
            project_id,
            CURRENT_DATE - ((n * 29) % 1825)::INTEGER,
            (ARRAY[10, 15, 20, 25, 30, 35, 40])[((n * 13) % 7)::INTEGER + 1]
        FROM numbered
    """
    with engine.begin() as connection:
        current_count = table_count(connection, "employee_projects")
        if current_count >= TARGETS["employee_projects"]:
            print(f"employee_projects: already has {current_count:,} rows")
            return
        employee_count = require_contiguous_ids(connection, "employees")
        project_count = require_contiguous_ids(connection, "projects")
        start_id = table_max_id(connection, "employee_projects") + 1
        needed = TARGETS["employee_projects"] - current_count
        connection.execute(
            text(statement),
            {
                "start_id": start_id,
                "needed": needed,
                "employee_count": employee_count,
                "project_count": project_count,
                "candidate_count": needed + employee_count * 2,
            },
        )
        actual_count = table_count(connection, "employee_projects")
        if actual_count != TARGETS["employee_projects"]:
            raise RuntimeError(
                f"employee_projects: expected 100,000 rows, found {actual_count:,}"
            )
        reset_identity_sequence(connection, "employee_projects")
    check_storage(engine, "employee_projects")


def fill_sales_orders_and_items(engine):
    with engine.begin() as connection:
        counts = {
            name: table_count(connection, name)
            for name in ("sales", "orders", "order_items")
        }
        if all(count >= TARGETS[name] for name, count in counts.items()):
            print("sales, orders, and order_items already meet their targets")
            return
        if len(set(counts.values())) != 1:
            raise RuntimeError(
                "sales, orders, and order_items must have equal row counts "
                "before they can be expanded together."
            )
        existing_sales_id = table_max_id(connection, "sales")
        if (
            table_max_id(connection, "orders") != existing_sales_id
            or table_max_id(connection, "order_items") != existing_sales_id
        ):
            raise RuntimeError(
                "sales, orders, and order_items IDs must match before expansion."
            )
        needed = TARGETS["sales"] - counts["sales"]
        if needed <= 0:
            raise RuntimeError("The related sales tables exceed their row target.")
        employee_count = require_contiguous_ids(connection, "employees")
        customer_count = require_contiguous_ids(connection, "customers")
        product_count = require_contiguous_ids(connection, "products")
        customer_duplicates = connection.execute(
            text(
                """
                SELECT COUNT(*) FROM (
                    SELECT name FROM public.customers
                    GROUP BY name HAVING COUNT(*) > 1
                ) d
                """
            )
        ).scalar_one()
        if customer_duplicates:
            raise RuntimeError("Customer names must be unique for sales mapping.")

        start_id = existing_sales_id + 1
        connection.execute(
            text(
                """
                INSERT INTO public.sales
                    (id, employee_id, customer, product, amount, sale_date)
                SELECT
                    :start_id + g.n,
                    ((g.n * 7919) % :employee_count)::INTEGER + 1,
                    c.name,
                    p.name,
                    (1000 + ((g.n * 7919) % 249001))::INTEGER,
                    CURRENT_DATE - ((g.n * 37) % 1095)::INTEGER
                FROM generate_series(0, :needed - 1) AS g(n)
                JOIN public.customers c
                  ON c.id = ((g.n * 37) % :customer_count)::INTEGER + 1
                JOIN public.products p
                  ON p.id = ((g.n * 7) % :product_count)::INTEGER + 1
                """
            ),
            {
                "start_id": start_id,
                "needed": needed,
                "employee_count": employee_count,
                "customer_count": customer_count,
                "product_count": product_count,
            },
        )
        connection.execute(
            text(
                """
                INSERT INTO public.orders
                    (id, customer_id, employee_id, order_date, status)
                SELECT s.id, c.id, s.employee_id, s.sale_date, 'Completed'
                FROM public.sales s
                JOIN public.customers c ON c.name = s.customer
                WHERE s.id >= :start_id
                """
            ),
            {"start_id": start_id},
        )
        connection.execute(
            text(
                """
                INSERT INTO public.order_items
                    (id, order_id, product_id, quantity, unit_price)
                SELECT s.id, s.id, p.id, 1, s.amount
                FROM public.sales s
                JOIN public.products p ON p.name = s.product
                WHERE s.id >= :start_id
                """
            ),
            {"start_id": start_id},
        )
        for table_name in ("sales", "orders", "order_items"):
            actual_count = table_count(connection, table_name)
            if actual_count != TARGETS[table_name]:
                raise RuntimeError(
                    f"{table_name}: expected 100,000 rows, found {actual_count:,}"
                )
            reset_identity_sequence(connection, table_name)
    check_storage(engine, "sales, orders, and order_items")


def fill_salary_history(engine):
    statement = """
        WITH candidates AS (
            SELECT
                e.id AS employee_id,
                e.salary,
                GREATEST(e.hire_date, CURRENT_DATE - 3650)
                    + (((CURRENT_DATE - GREATEST(e.hire_date, CURRENT_DATE - 3650))
                        * g.slot) / 19) AS effective_date,
                g.slot
            FROM public.employees e
            CROSS JOIN generate_series(0, 19) AS g(slot)
        ),
        available AS (
            SELECT DISTINCT ON (c.employee_id, c.effective_date)
                c.employee_id, c.salary, c.effective_date, c.slot
            FROM candidates c
            WHERE NOT EXISTS (
                SELECT 1 FROM public.salary_history h
                WHERE h.employee_id = c.employee_id
                  AND h.effective_date = c.effective_date
            )
            ORDER BY c.employee_id, c.effective_date, c.slot
        ),
        numbered AS (
            SELECT
                ROW_NUMBER() OVER (ORDER BY employee_id, slot) AS row_number,
                employee_id,
                salary,
                effective_date,
                slot
            FROM available
            ORDER BY employee_id, slot
            LIMIT :needed
        )
        INSERT INTO public.salary_history (id, employee_id, effective_date, salary)
        SELECT
            :start_id + row_number - 1,
            employee_id,
            effective_date,
            GREATEST(1, ROUND(salary * (0.70 + slot * 0.015))::INTEGER)
        FROM numbered
    """
    fill_sql_table(engine, "salary_history", TARGETS["salary_history"], statement)


def fill_project_milestones(engine):
    statement = """
        INSERT INTO public.project_milestones
            (id, project_id, name, due_date, status)
        SELECT
            :start_id + g.n,
            (g.n % :project_count)::INTEGER + 1,
            'Workstream milestone ' || ((g.n / :project_count)::INTEGER + 1),
            CURRENT_DATE + (((g.n * 17) % 1461) - 730)::INTEGER,
            CASE (g.n % 3)
                WHEN 0 THEN 'Not Started'
                WHEN 1 THEN 'In Progress'
                ELSE 'Completed'
            END
        FROM generate_series(0, :needed - 1) AS g(n)
    """
    with engine.begin() as connection:
        current_count = table_count(connection, "project_milestones")
        if current_count >= TARGETS["project_milestones"]:
            print(f"project_milestones: already has {current_count:,} rows")
            return
        project_count = require_contiguous_ids(connection, "projects")
        start_id = table_max_id(connection, "project_milestones") + 1
        connection.execute(
            text(statement),
            {
                "start_id": start_id,
                "needed": TARGETS["project_milestones"] - current_count,
                "project_count": project_count,
            },
        )
        if table_count(connection, "project_milestones") != TARGETS["project_milestones"]:
            raise RuntimeError("Could not fill project_milestones to its target.")
        reset_identity_sequence(connection, "project_milestones")
    check_storage(engine, "project_milestones")


def fill_employee_location_history(engine):
    today = date.today()
    rng = random.Random(8201)
    with engine.begin() as connection:
        current_count = table_count(connection, "employee_location_history")
        if current_count >= TARGETS["employee_location_history"]:
            print(
                "employee_location_history: "
                f"already has {current_count:,} rows"
            )
            return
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
        histories = connection.execute(
            text(
                """
                SELECT id, employee_id, location_id, start_date, end_date
                FROM public.employee_location_history
                ORDER BY employee_id, start_date, id
                """
            )
        ).mappings().all()
        by_employee = {}
        for row in histories:
            by_employee.setdefault(row["employee_id"], []).append(row)

        locations = connection.execute(
            text("SELECT id, city FROM public.office_locations ORDER BY id")
        ).all()
        location_ids = [row.id for row in locations]
        location_by_city = {row.city: row.id for row in locations}
        if not location_ids:
            raise RuntimeError("office_locations must contain offices before scaling.")

        plans = []
        desired_total = 0
        for employee in employees:
            employee_histories = by_employee.get(employee["id"], [])
            current_rows = [row for row in employee_histories if row["end_date"] is None]
            if employee_histories and len(current_rows) != 1:
                raise RuntimeError(
                    f"Employee {employee['id']} needs exactly one current office row."
                )
            current = current_rows[0] if current_rows else None
            current_start = (
                current["start_date"] if current else employee["hire_date"]
            )
            base_count = len(employee_histories) if employee_histories else 1
            available_days = max((today - current_start).days, 0)
            capacity = base_count + available_days
            desired = min(10, capacity)
            plans.append(
                {
                    "employee": employee,
                    "histories": employee_histories,
                    "current": current,
                    "current_start": current_start,
                    "capacity": capacity,
                    "desired": desired,
                }
            )
            desired_total += desired

        extra_needed = TARGETS["employee_location_history"] - desired_total
        for plan in sorted(
            plans,
            key=lambda row: row["capacity"] - row["desired"],
            reverse=True,
        ):
            if extra_needed <= 0:
                break
            extra = min(
                extra_needed,
                plan["capacity"] - plan["desired"],
            )
            plan["desired"] += extra
            extra_needed -= extra
        if extra_needed:
            raise RuntimeError(
                "Not enough employee tenure to create 100,000 non-overlapping "
                "location-history rows."
            )

        new_rows = []
        updates = []
        next_id = table_max_id(connection, "employee_location_history") + 1
        for plan in plans:
            employee = plan["employee"]
            employee_id = employee["id"]
            employee_histories = plan["histories"]
            current = plan["current"]
            desired = plan["desired"]
            current_start = plan["current_start"]
            existing_count = len(employee_histories)
            new_count = desired - existing_count if existing_count else desired
            if new_count <= 0:
                continue

            if current:
                prior_location_id = current["location_id"]
                transition_count = new_count
                first_start = current_start
            else:
                prior_location_id = location_by_city.get(
                    employee["location"], location_ids[0]
                )
                transition_count = new_count - 1
                first_start = employee["hire_date"]

            available_days = max((today - first_start).days, 0)
            if transition_count > available_days:
                raise RuntimeError(
                    f"Cannot create a non-overlapping location timeline for "
                    f"employee {employee_id}."
                )
            transition_dates = [
                first_start
                + timedelta(
                    days=(available_days * index + transition_count)
                    // (transition_count + 1)
                )
                for index in range(1, transition_count + 1)
            ]
            if current and transition_dates:
                updates.append(
                    {
                        "row_id": current["id"],
                        "end_date": transition_dates[0] - timedelta(days=1),
                    }
                )

            events = []
            if not current:
                events.append((first_start, prior_location_id))
            for transition_date in transition_dates:
                next_location = rng.choice(
                    [location_id for location_id in location_ids
                     if location_id != prior_location_id]
                )
                events.append((transition_date, next_location))
                prior_location_id = next_location

            if len(events) != new_count:
                raise RuntimeError(
                    f"Incorrect location event count for employee {employee_id}."
                )
            for index, (start_date, location_id) in enumerate(events):
                end_date = (
                    events[index + 1][0] - timedelta(days=1)
                    if index + 1 < len(events)
                    else None
                )
                new_rows.append(
                    (next_id, employee_id, location_id, start_date, end_date)
                )
                next_id += 1

        if updates:
            connection.execute(
                text(
                    """
                    UPDATE public.employee_location_history
                    SET end_date = :end_date
                    WHERE id = :row_id
                    """
                ),
                updates,
            )
        insert_values(
            connection,
            "employee_location_history",
            ("id", "employee_id", "location_id", "start_date", "end_date"),
            new_rows,
        )
        actual_count = table_count(connection, "employee_location_history")
        if actual_count != TARGETS["employee_location_history"]:
            raise RuntimeError(
                "employee_location_history: expected 100,000 rows, "
                f"found {actual_count:,}"
            )
        reset_identity_sequence(connection, "employee_location_history")
    check_storage(engine, "employee_location_history")


def fill_performance_reviews(engine):
    today = date.today()
    rng = random.Random(8202)
    with engine.begin() as connection:
        current_count = table_count(connection, "performance_reviews")
        if current_count >= TARGETS["performance_reviews"]:
            print(f"performance_reviews: already has {current_count:,} rows")
            return
        employee_ids = connection.execute(
            text("SELECT id FROM public.employees ORDER BY id")
        ).scalars().all()
        existing_keys = {
            (row.employee_id, row.review_period_start, row.review_period_end)
            for row in connection.execute(
                text(
                    """
                    SELECT employee_id, review_period_start, review_period_end
                    FROM public.performance_reviews
                    """
                )
            )
        }
        needed = TARGETS["performance_reviews"] - current_count
        start_id = table_max_id(connection, "performance_reviews") + 1
        years = range(today.year - 10, today.year)
        reviews = []
        review_id = start_id
        for employee_index, employee_id in enumerate(employee_ids):
            reviewer_id = employee_ids[(employee_index + 1) % len(employee_ids)]
            for review_year in years:
                period_start = date(review_year, 1, 1)
                period_end = date(review_year, 12, 31)
                key = (employee_id, period_start, period_end)
                if key in existing_keys:
                    continue
                reviews.append(
                    (
                        review_id,
                        employee_id,
                        reviewer_id,
                        period_start,
                        period_end,
                        min(date(review_year + 1, 1, 15), today),
                        Decimal(str(rng.choice((3.0, 3.5, 4.0, 4.5, 5.0)))),
                        f"Synthetic annual performance review for {review_year}.",
                    )
                )
                existing_keys.add(key)
                review_id += 1
                if len(reviews) == needed:
                    break
            if len(reviews) == needed:
                break
        if len(reviews) != needed:
            raise RuntimeError(
                "Not enough unique employee review periods to reach 100,000 rows."
            )
        insert_values(
            connection,
            "performance_reviews",
            (
                "id", "employee_id", "reviewer_id", "review_period_start",
                "review_period_end", "review_date", "rating", "comments",
            ),
            reviews,
        )
        if table_count(connection, "performance_reviews") != TARGETS["performance_reviews"]:
            raise RuntimeError("Could not fill performance_reviews to its target.")
        reset_identity_sequence(connection, "performance_reviews")
    check_storage(engine, "performance_reviews")


def fill_leave_requests(engine):
    statement = """
        WITH generated AS (
            SELECT
                g.n,
                CURRENT_DATE - ((g.n * 13) % 3650)::INTEGER AS start_date,
                (1 + (g.n % 5))::INTEGER AS leave_days
            FROM generate_series(0, :needed - 1) AS g(n)
        )
        INSERT INTO public.leave_requests
            (id, employee_id, leave_type, start_date, end_date,
             requested_days, status, requested_at)
        SELECT
            :start_id + g.n,
            ((g.n * 7919) % :employee_count)::INTEGER + 1,
            CASE (g.n % 5)
                WHEN 0 THEN 'Annual'
                WHEN 1 THEN 'Sick'
                WHEN 2 THEN 'Personal'
                WHEN 3 THEN 'Parental'
                ELSE 'Unpaid'
            END,
            g.start_date,
            g.start_date + g.leave_days - 1,
            g.leave_days::NUMERIC,
            CASE (g.n % 6)
                WHEN 0 THEN 'Pending'
                WHEN 1 THEN 'Rejected'
                WHEN 2 THEN 'Cancelled'
                ELSE 'Approved'
            END,
            ((g.start_date - (1 + (g.n % 30))::INTEGER)::TIMESTAMP
                + TIME '09:00') AT TIME ZONE 'UTC'
        FROM generated g
    """
    with engine.connect() as connection:
        employee_count = require_contiguous_ids(connection, "employees")
    fill_sql_table(
        engine,
        "leave_requests",
        TARGETS["leave_requests"],
        statement,
        {"employee_count": employee_count},
    )


def fill_employee_training(engine):
    statement = """
        WITH candidates AS (
            SELECT
                g.n,
                ((g.n % :employee_count)::INTEGER + 1) AS employee_id,
                (
                    (
                        ((g.n % :employee_count)::INTEGER + 1) * 7
                        + (g.n / :employee_count)::INTEGER * 5
                    ) % :course_count
                )::INTEGER + 1 AS course_id,
                GREATEST(
                    e.hire_date,
                    CURRENT_DATE - (100 + ((g.n * 37) % 2000))::INTEGER
                ) AS enrolled_on
            FROM generate_series(0, :candidate_count - 1) AS g(n)
            JOIN public.employees e
              ON e.id = (g.n % :employee_count)::INTEGER + 1
        ),
        available AS (
            SELECT c.*
            FROM candidates c
            WHERE NOT EXISTS (
                SELECT 1
                FROM public.employee_training et
                WHERE et.employee_id = c.employee_id
                  AND et.course_id = c.course_id
                  AND et.enrolled_on = c.enrolled_on
            )
            ORDER BY c.n
            LIMIT :needed
        ),
        details AS (
            SELECT
                a.*,
                CASE (a.n % 6)
                    WHEN 0 THEN 'In Progress'
                    WHEN 1 THEN 'Enrolled'
                    WHEN 2 THEN 'Cancelled'
                    ELSE 'Completed'
                END AS status
            FROM available a
        ),
        numbered AS (
            SELECT
                ROW_NUMBER() OVER (ORDER BY n) AS row_number,
                d.*,
                CASE
                    WHEN status = 'Completed'
                    THEN LEAST(CURRENT_DATE, enrolled_on + 30 + (n % 60)::INTEGER)
                    ELSE NULL
                END AS completed_on,
                CASE
                    WHEN status = 'Completed' THEN (65 + (n % 36))::NUMERIC
                    ELSE NULL
                END AS score
            FROM details d
        )
        INSERT INTO public.employee_training
            (id, employee_id, course_id, enrolled_on, completed_on, status, score)
        SELECT
            :start_id + row_number - 1,
            employee_id,
            course_id,
            enrolled_on,
            completed_on,
            status,
            score
        FROM numbered
    """
    with engine.connect() as connection:
        employee_count = require_contiguous_ids(connection, "employees")
        course_count = require_contiguous_ids(connection, "training_courses")
        current_count = table_count(connection, "employee_training")
    needed = max(TARGETS["employee_training"] - current_count, 0)
    fill_sql_table(
        engine,
        "employee_training",
        TARGETS["employee_training"],
        statement,
        {
            "employee_count": employee_count,
            "course_count": course_count,
            "candidate_count": needed + employee_count * 2,
        },
    )


def fill_procurement(engine):
    order_target = TARGETS["purchase_orders"]
    item_target = TARGETS["purchase_order_items"]
    invoice_target = TARGETS["vendor_invoices"]
    payment_target = TARGETS["vendor_payments"]
    with engine.begin() as connection:
        counts = {
            name: table_count(connection, name)
            for name in (
                "purchase_orders",
                "purchase_order_items",
                "vendor_invoices",
                "vendor_payments",
            )
        }
        if all(counts[name] >= target for name, target in (
            ("purchase_orders", order_target),
            ("purchase_order_items", item_target),
            ("vendor_invoices", invoice_target),
            ("vendor_payments", payment_target),
        )):
            print("procurement tables already meet their targets")
            return
        orders_needed = order_target - counts["purchase_orders"]
        items_needed = item_target - counts["purchase_order_items"]
        invoices_needed = invoice_target - counts["vendor_invoices"]
        payments_needed = payment_target - counts["vendor_payments"]
        if not (
            orders_needed == items_needed == invoices_needed
            and payments_needed == orders_needed + 821
        ):
            raise RuntimeError(
                "Existing procurement counts do not match the safe expansion "
                "plan; refusing to create inconsistent purchasing data."
            )
        order_start = table_max_id(connection, "purchase_orders") + 1
        item_start = table_max_id(connection, "purchase_order_items") + 1
        invoice_start = table_max_id(connection, "vendor_invoices") + 1
        payment_start = table_max_id(connection, "vendor_payments") + 1
        if order_start != invoice_start:
            raise RuntimeError(
                "Purchase order and invoice IDs must align for the seed dataset."
            )
        vendor_count = require_contiguous_ids(connection, "vendors")
        employee_count = require_contiguous_ids(connection, "employees")
        product_count = require_contiguous_ids(connection, "products")

        connection.execute(
            text(
                """
                INSERT INTO public.purchase_orders
                    (id, vendor_id, created_by_employee_id, order_date,
                     expected_delivery_date, status)
                SELECT
                    :start_id + g.n,
                    (g.n * 7 % :vendor_count)::INTEGER + 1,
                    (g.n * 7919 % :employee_count)::INTEGER + 1,
                    CURRENT_DATE - (60 + (g.n * 17 % 3590))::INTEGER,
                    CURRENT_DATE - (60 + (g.n * 17 % 3590))::INTEGER
                        + (7 + (g.n % 39))::INTEGER,
                    CASE (g.n % 4)
                        WHEN 0 THEN 'Approved'
                        WHEN 1 THEN 'Partially Received'
                        ELSE 'Received'
                    END
                FROM generate_series(0, :needed - 1) AS g(n)
                """
            ),
            {
                "start_id": order_start,
                "needed": orders_needed,
                "vendor_count": vendor_count,
                "employee_count": employee_count,
            },
        )
        connection.execute(
            text(
                """
                INSERT INTO public.purchase_order_items
                    (id, purchase_order_id, product_id, quantity, unit_cost)
                SELECT
                    :item_start + g.n,
                    :order_start + g.n,
                    (g.n * 7 % :product_count)::INTEGER + 1,
                    (1 + g.n % 12)::INTEGER,
                    ROUND(
                        p.list_price
                        * (0.65 + ((g.n * 13 % 46) / 100.0)),
                        2
                    )
                FROM generate_series(0, :needed - 1) AS g(n)
                JOIN public.products p
                  ON p.id = (g.n * 7 % :product_count)::INTEGER + 1
                """
            ),
            {
                "item_start": item_start,
                "order_start": order_start,
                "needed": items_needed,
                "product_count": product_count,
            },
        )
        connection.execute(
            text(
                """
                WITH new_items AS (
                    SELECT
                        i.purchase_order_id,
                        o.vendor_id,
                        o.order_date,
                        SUM(i.quantity * i.unit_cost)::NUMERIC(14,2) AS total_amount
                    FROM public.purchase_order_items i
                    JOIN public.purchase_orders o ON o.id = i.purchase_order_id
                    WHERE i.purchase_order_id >= :order_start
                    GROUP BY i.purchase_order_id, o.vendor_id, o.order_date
                )
                INSERT INTO public.vendor_invoices
                    (id, vendor_id, purchase_order_id, invoice_number,
                     invoice_date, due_date, total_amount, status)
                SELECT
                    purchase_order_id,
                    vendor_id,
                    purchase_order_id,
                    'BULK-' || purchase_order_id::TEXT,
                    order_date + 10,
                    order_date + 40,
                    total_amount,
                    CASE
                        WHEN purchase_order_id - :order_start < 821
                        THEN 'Partially Paid'
                        ELSE 'Paid'
                    END
                FROM new_items
                """
            ),
            {"order_start": order_start},
        )
        connection.execute(
            text(
                """
                WITH payment_parts AS (
                    SELECT
                        i.id AS invoice_id,
                        i.total_amount,
                        i.invoice_date,
                        g.part
                    FROM public.vendor_invoices i
                    CROSS JOIN LATERAL generate_series(
                        1,
                        CASE WHEN i.id - :order_start < 821 THEN 2 ELSE 1 END
                    ) AS g(part)
                    WHERE i.id >= :order_start
                ),
                numbered AS (
                    SELECT
                        ROW_NUMBER() OVER (ORDER BY invoice_id, part) AS row_number,
                        invoice_id,
                        total_amount,
                        invoice_date,
                        part
                    FROM payment_parts
                )
                INSERT INTO public.vendor_payments
                    (id, invoice_id, payment_date, amount, payment_method,
                     status, reference)
                SELECT
                    :payment_start + row_number - 1,
                    invoice_id,
                    invoice_date + 10 + part,
                    CASE
                        WHEN invoice_id - :order_start < 821
                        THEN ROUND(total_amount * 0.25, 2)
                        ELSE total_amount
                    END,
                    CASE (invoice_id % 4)
                        WHEN 0 THEN 'Bank Transfer'
                        WHEN 1 THEN 'Credit Card'
                        WHEN 2 THEN 'Cheque'
                        ELSE 'Cash'
                    END,
                    'Completed',
                    'BULK-PAY-' || invoice_id::TEXT || '-' || part::TEXT
                FROM numbered
                """
            ),
            {
                "order_start": order_start,
                "payment_start": payment_start,
            },
        )
        for table_name, target in (
            ("purchase_orders", order_target),
            ("purchase_order_items", item_target),
            ("vendor_invoices", invoice_target),
            ("vendor_payments", payment_target),
        ):
            actual_count = table_count(connection, table_name)
            if actual_count != target:
                raise RuntimeError(
                    f"{table_name}: expected {target:,} rows, "
                    f"found {actual_count:,}"
                )
            reset_identity_sequence(connection, table_name)
    check_storage(engine, "procurement tables")


def fill_support_tickets(engine):
    statement = """
        WITH generated AS (
            SELECT
                g.n,
                NOW() - (1 + (g.n % 730)) * INTERVAL '1 day'
                    - (g.n % 24) * INTERVAL '1 hour' AS opened_at,
                CASE (g.n % 5)
                    WHEN 0 THEN 'Open'
                    WHEN 1 THEN 'In Progress'
                    WHEN 2 THEN 'Waiting on Customer'
                    WHEN 3 THEN 'Resolved'
                    ELSE 'Closed'
                END AS status
            FROM generate_series(0, :needed - 1) AS g(n)
        )
        INSERT INTO public.support_tickets
            (id, customer_id, assigned_employee_id, subject, description,
             priority, status, channel, opened_at, closed_at)
        SELECT
            :start_id + g.n,
            (g.n * 37 % :customer_count)::INTEGER + 1,
            CASE
                WHEN g.n % 5 = 0 THEN NULL
                ELSE (g.n * 7919 % :employee_count)::INTEGER + 1
            END,
            CASE (g.n % 6)
                WHEN 0 THEN 'Unable to access account'
                WHEN 1 THEN 'Question about recent order'
                WHEN 2 THEN 'Request to update company details'
                WHEN 3 THEN 'Product configuration assistance'
                WHEN 4 THEN 'Invoice clarification'
                ELSE 'Service availability question'
            END,
            'Synthetic support case #' || (:start_id + g.n)::TEXT
                || ' with customer follow-up details.',
            CASE (g.n % 4)
                WHEN 0 THEN 'Low'
                WHEN 1 THEN 'Medium'
                WHEN 2 THEN 'High'
                ELSE 'Urgent'
            END,
            g.status,
            CASE (g.n % 4)
                WHEN 0 THEN 'Email'
                WHEN 1 THEN 'Phone'
                WHEN 2 THEN 'Web'
                ELSE 'In Person'
            END,
            g.opened_at,
            CASE
                WHEN g.status IN ('Resolved', 'Closed')
                THEN LEAST(NOW(), g.opened_at + (1 + (g.n % 72)) * INTERVAL '1 hour')
                ELSE NULL
            END
        FROM generated g
    """
    with engine.connect() as connection:
        employee_count = require_contiguous_ids(connection, "employees")
        customer_count = require_contiguous_ids(connection, "customers")
    fill_sql_table(
        engine,
        "support_tickets",
        TARGETS["support_tickets"],
        statement,
        {
            "employee_count": employee_count,
            "customer_count": customer_count,
        },
    )


def validate_targets(engine):
    failures = []
    with engine.connect() as connection:
        for table_name, target in TARGETS.items():
            actual = table_count(connection, table_name)
            print(f"{table_name}: {actual:,} / {target:,}")
            if actual < target:
                failures.append(f"{table_name} has {actual:,}, target {target:,}")
        total_rows = sum(
            table_count(connection, name)
            for name in (*TARGETS.keys(), "departments", "products")
        )
        database_bytes = connection.execute(
            text("SELECT pg_database_size(current_database())")
        ).scalar_one()
    print(f"Total rows across all 23 tables: {total_rows:,}")
    if failures:
        raise RuntimeError("Some table targets were not reached: " + "; ".join(failures))
    print(f"Final database size: {database_bytes / 1_000_000:.1f} MB")


def main():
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
        ensure_tables(engine)
        check_storage(engine, "Before scaling")
        add_dimension_rows(engine)
        fill_employee_projects(engine)
        fill_sales_orders_and_items(engine)
        fill_salary_history(engine)
        fill_project_milestones(engine)
        fill_employee_location_history(engine)
        fill_performance_reviews(engine)
        fill_leave_requests(engine)
        fill_employee_training(engine)
        fill_procurement(engine)
        fill_support_tickets(engine)
        validate_targets(engine)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
