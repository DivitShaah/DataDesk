"""
backend.py: turns a plain-English question into SQL using the Groq API.

app.py calls generate_sql(question) and expects a dictionary:
    {"sql": "...", "explanation": "..."}
Any exception raised here is caught by app.py and shown as
"The query could not be generated." The details go to the terminal.

Setup:
    pip install groq
    set the GROQ_API_KEY environment variable (never write the key in code)
"""
import json
import re

# If you get a "model not found" error, pick a current model ID from
# https://console.groq.com/docs/models and change this line.
MODEL = "openai/gpt-oss-120b"

# What the model is told about the database. If you add a table or column,
# add it here as well, or the model will not know it exists.
SCHEMA_TEXT = """
Database: PostgreSQL on Supabase. All records are synthetic sample data.

departments(id INTEGER, name TEXT, location TEXT)
  Departments include Engineering, Sales, HR, Finance, Legal, Operations,
  Marketing, and Customer Support. Legal and Operations have no employees.

employees(id INTEGER, name TEXT, department_id INTEGER, job_title TEXT,
          salary INTEGER, hire_date DATE)
  department_id matches departments.id. salary is annual pay.
  hire_date is a DATE.

projects(id INTEGER, name TEXT, department_id INTEGER, status TEXT, budget INTEGER)
  department_id matches departments.id.

employee_projects(id INTEGER, employee_id INTEGER, project_id INTEGER,
                  assigned_date DATE, hours_per_week INTEGER)
  employee_id matches employees.id; project_id matches projects.id.

sales(id INTEGER, employee_id INTEGER, customer TEXT, product TEXT,
      amount INTEGER, sale_date DATE)
  employee_id matches employees.id. Customer names and sales records are synthetic.
  sale_date is a DATE.
  This is the simple sales table. Do not combine it with orders when summing revenue.

customers(id INTEGER, name TEXT, industry TEXT, city TEXT, state TEXT, created_at DATE)

products(id INTEGER, name TEXT, category TEXT, list_price INTEGER)

orders(id INTEGER, customer_id INTEGER, employee_id INTEGER, order_date DATE,
       status TEXT)
  customer_id matches customers.id; employee_id matches employees.id.
  Each order mirrors one record in sales.

order_items(id INTEGER, order_id INTEGER, product_id INTEGER,
            quantity INTEGER, unit_price INTEGER)
  order_id matches orders.id; product_id matches products.id.
  Order value is SUM(quantity * unit_price). Each seeded order has one item.

salary_history(id INTEGER, employee_id INTEGER, effective_date DATE, salary INTEGER)
  employee_id matches employees.id. Employees have multiple historical salary records (2 to 21 per employee in the scaled dataset).

project_milestones(id INTEGER, project_id INTEGER, name TEXT, due_date DATE,
                   status TEXT)
  project_id matches projects.id.

office_locations(id INTEGER, name TEXT, city TEXT, state TEXT, country TEXT,
                 timezone TEXT)

employee_location_history(id INTEGER, employee_id INTEGER, location_id INTEGER,
                          start_date DATE, end_date DATE)
  employee_id matches employees.id; location_id matches office_locations.id.
  end_date IS NULL marks the employee's current office.

performance_reviews(id INTEGER, employee_id INTEGER, reviewer_id INTEGER,
                    review_period_start DATE, review_period_end DATE,
                    review_date DATE, rating NUMERIC, comments TEXT)
  employee_id and reviewer_id both match employees.id; they are different people.

leave_requests(id INTEGER, employee_id INTEGER, leave_type TEXT, start_date DATE,
               end_date DATE, requested_days NUMERIC, status TEXT,
               requested_at TIMESTAMPTZ)
  employee_id matches employees.id. requested_days counts calendar days.

training_courses(id INTEGER, name TEXT, category TEXT, duration_hours NUMERIC,
                 is_required BOOLEAN)

employee_training(id INTEGER, employee_id INTEGER, course_id INTEGER,
                  enrolled_on DATE, completed_on DATE, status TEXT, score NUMERIC)
  employee_id matches employees.id; course_id matches training_courses.id.
  Completed enrollments have a completion date and score.

vendors(id INTEGER, name TEXT, contact_name TEXT, email TEXT, phone TEXT,
        city TEXT, state TEXT, country TEXT, active BOOLEAN, created_at DATE)

purchase_orders(id INTEGER, vendor_id INTEGER, created_by_employee_id INTEGER,
                order_date DATE, expected_delivery_date DATE, status TEXT)
  vendor_id matches vendors.id; created_by_employee_id matches employees.id.

purchase_order_items(id INTEGER, purchase_order_id INTEGER, product_id INTEGER,
                     quantity INTEGER, unit_cost NUMERIC)
  purchase_order_id matches purchase_orders.id; product_id matches products.id.
  Purchase order total is SUM(quantity * unit_cost).

vendor_invoices(id INTEGER, vendor_id INTEGER, purchase_order_id INTEGER,
                invoice_number TEXT, invoice_date DATE, due_date DATE,
                total_amount NUMERIC, status TEXT)
  vendor_id matches vendors.id; purchase_order_id matches purchase_orders.id.
  Seeded invoice totals equal the related purchase order item totals.

vendor_payments(id INTEGER, invoice_id INTEGER, payment_date DATE,
                amount NUMERIC, payment_method TEXT, status TEXT, reference TEXT)
  invoice_id matches vendor_invoices.id. Sum completed payments to find paid
  amounts; some invoices are unpaid or partially paid.

support_tickets(id INTEGER, customer_id INTEGER, assigned_employee_id INTEGER,
                subject TEXT, description TEXT, priority TEXT, status TEXT,
                channel TEXT, opened_at TIMESTAMPTZ, closed_at TIMESTAMPTZ)
  customer_id matches customers.id; assigned_employee_id matches employees.id
  when it is not NULL.
"""

def build_system_prompt(schema_text: str, *, dialect: str = "PostgreSQL") -> str:
    """Build a schema-aware read-only SQL generation prompt for any supported target."""
    if dialect.lower() == "sqlite":
        dialect_rules = (
            "- For dates, use SQLite syntax, for example DATE('now', '-2 years') or strftime('%Y', ...).\n"
            "- Write valid SQLite SELECT syntax only (do not use ILIKE, DATE_TRUNC, or :: casts)."
        )
    else:
        dialect_rules = (
            "- For current employee office assignments if present, filter employee_location_history\n"
            "  with end_date IS NULL. Include the date range when reporting past offices.\n"
            "- Do not join sales and orders to sum revenue if both exist; orders mirror sales.\n"
            "- For dates, use PostgreSQL syntax, for example CURRENT_DATE - INTERVAL '5 years'."
        )

    return f"""You turn questions about a database into one {dialect} query.

{schema_text}

Rules:
- Write exactly one read-only SELECT statement. No other statement type.
  Use no semicolon except one at the very end.
- Use only the tables and columns listed above. Never invent a column or table.
{dialect_rules}
- Give result columns readable aliases.
- If the question cannot be answered from these tables, set "answerable" to false.
- Write the explanation for a non-technical manager: 2 to 4 short plain sentences,
  with no SQL jargon.

Reply with a single JSON object and nothing else, in this form:
{{"answerable": true, "sql": "...", "explanation": "..."}}
"""


SYSTEM_PROMPT = build_system_prompt(SCHEMA_TEXT, dialect="PostgreSQL")


def parse_reply(text):
    """Turns the model's reply text into {"sql": ..., "explanation": ...}.

    Raises an exception if the reply is not usable.
    """
    # Take everything from the first { to the last }, in case the model
    # added markdown fences or a sentence around the JSON.
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match is None:
        raise ValueError("The model reply did not contain JSON.")
    data = json.loads(match.group(0))

    if data.get("answerable") is False:
        raise ValueError("The question cannot be answered from the available tables.")

    sql = data["sql"]
    explanation = data["explanation"]
    if not isinstance(sql, str) or not sql.strip():
        raise ValueError("The model returned no SQL.")
    return {"sql": sql.strip(), "explanation": str(explanation).strip()}


def generate_sql_for_schema(question, schema_text, *, dialect="PostgreSQL"):
    """Generate SQL and an explanation against a supplied schema and SQL dialect."""
    from groq import Groq
    from services.config import sync_groq_env_from_secrets

    sync_groq_env_from_secrets()
    client = Groq()  # reads GROQ_API_KEY from the environment
    system_prompt = (
        SYSTEM_PROMPT
        if schema_text == SCHEMA_TEXT and dialect == "PostgreSQL"
        else build_system_prompt(schema_text, dialect=dialect)
    )
    completion = client.chat.completions.create(
        model=MODEL,
        temperature=0,  # reduces sampling variability; it does not guarantee correctness
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": question},
        ],
    )
    return parse_reply(completion.choices[0].message.content or "")


def generate_sql(question):
    """Takes the question text. Returns a dict with "sql" and "explanation"."""
    return generate_sql_for_schema(question, SCHEMA_TEXT, dialect="PostgreSQL")