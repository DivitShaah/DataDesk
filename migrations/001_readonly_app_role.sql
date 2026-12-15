BEGIN;

CREATE ROLE nl2sql_app
    LOGIN
    NOINHERIT
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOREPLICATION
    NOBYPASSRLS
    CONNECTION LIMIT 20;

DO $grant_connect$
BEGIN
    EXECUTE format(
        'GRANT CONNECT ON DATABASE %I TO nl2sql_app',
        current_database()
    );
END;
$grant_connect$;

GRANT USAGE ON SCHEMA public TO nl2sql_app;
GRANT SELECT ON TABLE
    public.customers,
    public.departments,
    public.employee_location_history,
    public.employee_projects,
    public.employee_training,
    public.employees,
    public.leave_requests,
    public.office_locations,
    public.order_items,
    public.orders,
    public.performance_reviews,
    public.products,
    public.project_milestones,
    public.projects,
    public.purchase_order_items,
    public.purchase_orders,
    public.salary_history,
    public.sales,
    public.support_tickets,
    public.training_courses,
    public.vendor_invoices,
    public.vendor_payments,
    public.vendors
TO nl2sql_app;

ALTER TABLE public.customers ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.customers
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.departments ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.departments
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.employee_location_history ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.employee_location_history
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.employee_projects ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.employee_projects
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.employee_training ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.employee_training
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.employees ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.employees
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.leave_requests ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.leave_requests
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.office_locations ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.office_locations
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.order_items ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.order_items
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.orders
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.performance_reviews ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.performance_reviews
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.products ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.products
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.project_milestones ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.project_milestones
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.projects
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.purchase_order_items ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.purchase_order_items
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.purchase_orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.purchase_orders
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.salary_history ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.salary_history
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.sales ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.sales
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.support_tickets ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.support_tickets
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.training_courses ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.training_courses
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.vendor_invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.vendor_invoices
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.vendor_payments ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.vendor_payments
    FOR SELECT TO nl2sql_app USING (true);
ALTER TABLE public.vendors ENABLE ROW LEVEL SECURITY;
CREATE POLICY nl2sql_app_read ON public.vendors
    FOR SELECT TO nl2sql_app USING (true);

COMMIT;
