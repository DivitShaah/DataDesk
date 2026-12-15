from pathlib import Path

import streamlit as st
from dotenv import load_dotenv

from db import create_database_engine
from services.auth_service import AuthenticationError, verify_session
from services.config import is_supabase_auth_configured, sync_groq_env_from_secrets
from ui.admin_dashboard import render_admin_dashboard_block
from ui.public_demo import render_public_demo_block
from ui.shared import (
    CUSTOM_CSS,
    format_sql,
    section_heading,
    show_error,
    show_table,
)
from ui.workspace import render_workspace_block

st.set_page_config(page_title="Natural Language to SQL Generator", layout="centered")

# Read environment settings from the root .env file and sync Streamlit secrets
load_dotenv(Path(__file__).parent / ".env")
sync_groq_env_from_secrets()


@st.cache_resource
def get_database_engine():
    """Return the restricted nl2sql_app engine used strictly by the Presentation Demo."""
    return create_database_engine()


st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


# 3. Example questions and table descriptions
EXAMPLES = [
    "Show the top 5 employees with the highest salary",
    "Average salary in each department",
    "Which departments have no employees",
    "Employees hired in the last two years",
]

SCHEMA = {
    "employees": {
        "id": "Unique identifier for each employee.",
        "name": "Employee's full name.",
        "department_id": "Identifier of the employee's department.",
        "job_title": "Employee's job title.",
        "salary": "Employee's annual salary.",
        "hire_date": "Date the employee was hired.",
    },
    "departments": {
        "id": "Unique identifier for each department.",
        "name": "Department name.",
        "location": "Department's office location.",
    },
    "projects": {
        "id": "Unique identifier for each project.",
        "name": "Project name.",
        "department_id": "Identifier of the department responsible for the project.",
        "status": "Project status.",
        "budget": "Project budget.",
    },
    "employee_projects": {
        "id": "Unique identifier for each project assignment.",
        "employee_id": "Identifier of the assigned employee.",
        "project_id": "Identifier of the project.",
        "assigned_date": "Date the employee joined the project.",
        "hours_per_week": "Employee's planned weekly hours for the project.",
    },
    "sales": {
        "id": "Unique identifier for each sales record.",
        "employee_id": "Identifier of the employee responsible for the sale.",
        "customer": "Synthetic customer company name.",
        "product": "Product or service sold.",
        "amount": "Sale amount.",
        "sale_date": "Date the sale was recorded.",
    },
    "customers": {
        "id": "Unique identifier for each customer.",
        "name": "Customer company name.",
        "industry": "Customer's industry.",
        "city": "Customer's city.",
        "state": "Customer's state.",
        "created_at": "Date the customer record was created.",
    },
    "products": {
        "id": "Unique identifier for each product.",
        "name": "Product name.",
        "category": "Product category.",
        "list_price": "Standard listed price.",
    },
    "orders": {
        "id": "Unique identifier for each order.",
        "customer_id": "Identifier of the customer who placed the order.",
        "employee_id": "Identifier of the employee who handled the order.",
        "order_date": "Date the order was placed.",
        "status": "Order status: Pending, Completed, or Cancelled.",
    },
    "order_items": {
        "id": "Unique identifier for each order line.",
        "order_id": "Identifier of the order.",
        "product_id": "Identifier of the product.",
        "quantity": "Number of product units in the order line.",
        "unit_price": "Price per unit for this order line.",
    },
    "salary_history": {
        "id": "Unique identifier for each salary record.",
        "employee_id": "Identifier of the employee.",
        "effective_date": "Date this salary took effect.",
        "salary": "Employee's annual salary on that date.",
    },
    "project_milestones": {
        "id": "Unique identifier for each project milestone.",
        "project_id": "Identifier of the project.",
        "name": "Milestone name.",
        "due_date": "Milestone due date.",
        "status": "Milestone status.",
    },
    "office_locations": {
        "id": "Unique identifier for each office.",
        "name": "Office name.",
        "city": "Office city.",
        "state": "Office state.",
        "country": "Office country.",
        "timezone": "Office timezone.",
    },
    "employee_location_history": {
        "id": "Unique identifier for each employee location period.",
        "employee_id": "Identifier of the employee.",
        "location_id": "Identifier of the office.",
        "start_date": "First date at this office.",
        "end_date": "Last date at this office; null means current.",
    },
    "performance_reviews": {
        "id": "Unique identifier for each review.",
        "employee_id": "Identifier of the reviewed employee.",
        "reviewer_id": "Identifier of the reviewing employee.",
        "review_period_start": "First date in the review period.",
        "review_period_end": "Last date in the review period.",
        "review_date": "Date the review was completed.",
        "rating": "Review rating from 1 to 5.",
        "comments": "Written review comments.",
    },
    "leave_requests": {
        "id": "Unique identifier for each leave request.",
        "employee_id": "Identifier of the employee requesting leave.",
        "leave_type": "Annual, Sick, Personal, Parental, or Unpaid leave.",
        "start_date": "First day of the requested leave.",
        "end_date": "Last day of the requested leave.",
        "requested_days": "Number of requested calendar days.",
        "status": "Pending, Approved, Rejected, or Cancelled.",
        "requested_at": "Timestamp when the request was submitted.",
    },
    "training_courses": {
        "id": "Unique identifier for each training course.",
        "name": "Course name.",
        "category": "Course category.",
        "duration_hours": "Course duration in hours.",
        "is_required": "Whether the course is required.",
    },
    "employee_training": {
        "id": "Unique identifier for each employee enrollment.",
        "employee_id": "Identifier of the enrolled employee.",
        "course_id": "Identifier of the training course.",
        "enrolled_on": "Enrollment date.",
        "completed_on": "Completion date, if completed.",
        "status": "Enrolled, In Progress, Completed, or Cancelled.",
        "score": "Course score from 0 to 100, when completed.",
    },
    "vendors": {
        "id": "Unique identifier for each vendor.",
        "name": "Vendor company name.",
        "contact_name": "Vendor contact person.",
        "email": "Vendor contact email.",
        "phone": "Vendor contact phone.",
        "city": "Vendor city.",
        "state": "Vendor state.",
        "country": "Vendor country.",
        "active": "Whether the vendor is active.",
        "created_at": "Date the vendor record was created.",
    },
    "purchase_orders": {
        "id": "Unique identifier for each purchase order.",
        "vendor_id": "Identifier of the vendor.",
        "created_by_employee_id": "Employee who created the order.",
        "order_date": "Purchase order date.",
        "expected_delivery_date": "Expected delivery date.",
        "status": "Draft, Submitted, Approved, Partially Received, Received, or Cancelled.",
    },
    "purchase_order_items": {
        "id": "Unique identifier for each purchase order line.",
        "purchase_order_id": "Identifier of the purchase order.",
        "product_id": "Identifier of the product.",
        "quantity": "Number of units ordered.",
        "unit_cost": "Cost per unit.",
    },
    "vendor_invoices": {
        "id": "Unique identifier for each vendor invoice.",
        "vendor_id": "Identifier of the vendor.",
        "purchase_order_id": "Identifier of the related purchase order.",
        "invoice_number": "Vendor invoice reference.",
        "invoice_date": "Invoice date.",
        "due_date": "Payment due date.",
        "total_amount": "Invoice amount.",
        "status": "Received, Partially Paid, Paid, Overdue, or Cancelled.",
    },
    "vendor_payments": {
        "id": "Unique identifier for each vendor payment.",
        "invoice_id": "Identifier of the invoice being paid.",
        "payment_date": "Payment date.",
        "amount": "Payment amount.",
        "payment_method": "Bank Transfer, Credit Card, Cheque, or Cash.",
        "status": "Pending, Completed, Failed, or Refunded.",
        "reference": "Payment reference.",
    },
    "support_tickets": {
        "id": "Unique identifier for each support ticket.",
        "customer_id": "Identifier of the customer who opened the ticket.",
        "assigned_employee_id": "Assigned employee, if any.",
        "subject": "Ticket subject.",
        "description": "Ticket description.",
        "priority": "Low, Medium, High, or Urgent.",
        "status": "Open, In Progress, Waiting on Customer, Resolved, or Closed.",
        "channel": "Email, Phone, Web, or In Person.",
        "opened_at": "Timestamp when the ticket was opened.",
        "closed_at": "Closing timestamp, if resolved or closed.",
    },
}


# 4. Server-side session verification & 3-Block SaaS Navigation
def _resolve_verified_user():
    access_token = st.session_state.get("auth_access_token")
    if not access_token or not is_supabase_auth_configured():
        return None
    try:
        user = verify_session(
            access_token,
            refresh_token=st.session_state.get("auth_refresh_token", ""),
        )
        st.session_state["auth_access_token"] = user.access_token
        st.session_state["auth_refresh_token"] = user.refresh_token
        return user
    except AuthenticationError as exc:
        st.session_state.pop("auth_access_token", None)
        st.session_state.pop("auth_refresh_token", None)
        st.warning(str(exc))
        return None
    except Exception:
        return None


verified_user = _resolve_verified_user()

st.title("Natural Language to SQL Generator")

nav_options = ["Public Demo", "User Workspace"]
if verified_user is not None and verified_user.role == "admin":
    nav_options.append("Admin Dashboard")

active_block = st.radio(
    "Navigation",
    options=nav_options,
    horizontal=True,
    label_visibility="collapsed",
)
st.divider()

if active_block == "Public Demo":
    render_public_demo_block(
        user_id=verified_user.user_id if verified_user is not None else None
    )
elif active_block == "User Workspace":
    render_workspace_block(
        verified_user=verified_user,
        company_examples=EXAMPLES,
        company_schema=SCHEMA,
        company_engine_factory=get_database_engine,
    )
else:
    render_admin_dashboard_block(verified_user)