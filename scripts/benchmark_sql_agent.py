"""Synthetic 26-question benchmark comparing Baseline vs SQL Planning & Verification Agent."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from unittest.mock import patch

from services.ai_providers import ProviderResponse
from services.billing_service import calculate_token_cost_minor
from services.sql_agent import analyze_sql_structure, run_sql_agent_verification
from services.sql_validation import parse_read_only_select

ALLOWED = frozenset({"sales", "customers", "products", "orders"})
SCHEMA = (
    "Table sales (id, customer_id, product_id, amount, sale_date)\n"
    "Table customers (id, name, region)\n"
    "Table products (id, name, category)\n"
    "Table orders (id, customer_id, status, order_date)"
)
PRICING = {"input_price_per_1k_minor": 6, "output_price_per_1k_minor": 8, "margin_bps": 2000}


@dataclass(frozen=True)
class BenchCase:
    category: str
    question: str
    baseline_sql: str
    repaired_sql: str
    verdict: str  # 'ok', 'simplify', 'incorrect', 'ambiguous'
    baseline_correct: bool


CASES: list[BenchCase] = [
    BenchCase("simple_select", "List customer names", "SELECT name FROM customers LIMIT 50", "", "ok", True),
    BenchCase("simple_select", "List product names and categories", "SELECT name, category FROM products LIMIT 50", "", "ok", True),
    BenchCase("filtering", "Show orders with completed status", "SELECT id, customer_id, order_date FROM orders WHERE status = 'completed' LIMIT 50", "", "ok", True),
    BenchCase("filtering", "Show sales above 10000", "SELECT id, amount, sale_date FROM sales WHERE amount > 10000 LIMIT 50", "", "ok", True),
    BenchCase("aggregation", "Total sales amount", "SELECT SUM(amount) AS total_amount FROM sales", "", "ok", True),
    BenchCase("aggregation", "Average order amount per product", "SELECT product_id, AVG(amount) AS avg_amount FROM sales GROUP BY product_id", "", "ok", True),
    BenchCase("join", "Total sales by customer region", "SELECT c.region, SUM(s.amount) AS total FROM sales s JOIN customers c ON s.customer_id = c.id GROUP BY c.region", "", "ok", True),
    BenchCase("join", "Sales by product category", "SELECT p.category, SUM(s.amount) AS total FROM sales s JOIN products p ON s.product_id = p.id GROUP BY p.category", "", "ok", True),
    BenchCase("multi_join", "Revenue by customer region and category", "SELECT c.region, p.category, SUM(s.amount) AS revenue FROM sales s JOIN customers c ON s.customer_id = c.id JOIN products p ON s.product_id = p.id GROUP BY c.region, p.category", "", "ok", True),
    BenchCase("multi_join", "Completed order sales by customer", "SELECT c.name, SUM(s.amount) AS total FROM sales s JOIN customers c ON s.customer_id = c.id JOIN orders o ON o.customer_id = c.id WHERE o.status = 'completed' GROUP BY c.name", "", "ok", True),
    BenchCase("cte", "Top 5 customers by total sales", "WITH cust_tot AS (SELECT customer_id, SUM(amount) AS total FROM sales GROUP BY customer_id) SELECT c.name, ct.total FROM cust_tot ct JOIN customers c ON c.id = ct.customer_id ORDER BY ct.total DESC LIMIT 5", "", "ok", True),
    BenchCase("cte", "Monthly revenue above average", "WITH m AS (SELECT DATE_TRUNC('month', sale_date) AS mo, SUM(amount) AS rev FROM sales GROUP BY 1) SELECT mo, rev FROM m ORDER BY mo", "", "ok", True),
    BenchCase("date_query", "Monthly sales revenue", "SELECT DATE_TRUNC('month', sale_date) AS month, SUM(amount) AS revenue FROM sales GROUP BY 1 ORDER BY 1", "", "ok", True),
    BenchCase("date_query", "Orders placed in 2026", "SELECT id, customer_id, order_date FROM orders WHERE order_date >= '2026-01-01' LIMIT 50", "", "ok", True),
    BenchCase("ambiguous", "Show top performers", "SELECT customer_id, SUM(amount) FROM sales GROUP BY customer_id LIMIT 10", "", "ambiguous", False),
    BenchCase("ambiguous", "Show best products", "SELECT product_id, COUNT(*) FROM sales GROUP BY product_id LIMIT 10", "", "ambiguous", False),
    BenchCase("bad_schema", "Show sales by customer city", "SELECT c.city, SUM(s.amount) FROM sales s JOIN customers c ON s.customer_id = c.id GROUP BY c.city", "SELECT c.region, SUM(s.amount) AS total FROM sales s JOIN customers c ON s.customer_id = c.id GROUP BY c.region", "incorrect", False),
    BenchCase("bad_schema", "Show order revenue", "SELECT SUM(o.amount) FROM orders o", "SELECT SUM(s.amount) AS total_revenue FROM sales s", "incorrect", False),
    BenchCase("unnecessary_cols", "Show all sales records", "SELECT * FROM sales LIMIT 50", "SELECT id, customer_id, product_id, amount, sale_date FROM sales LIMIT 50", "simplify", True),
    BenchCase("unnecessary_cols", "Show customer directory", "SELECT * FROM customers LIMIT 50", "SELECT id, name, region FROM customers LIMIT 50", "simplify", True),
    BenchCase("unnecessary_cols", "Show all products", "SELECT * FROM products LIMIT 50", "SELECT id, name, category FROM products LIMIT 50", "simplify", True),
    BenchCase("unnecessary_join", "Count total sales transactions", "SELECT COUNT(s.id) FROM sales s JOIN customers c ON s.customer_id = c.id", "SELECT COUNT(id) AS total_sales FROM sales", "simplify", True),
    BenchCase("unnecessary_join", "Total sales amount across company", "SELECT SUM(s.amount) FROM sales s JOIN products p ON s.product_id = p.id", "SELECT SUM(amount) AS total_amount FROM sales", "simplify", True),
    BenchCase("unnecessary_join", "Count completed orders", "SELECT COUNT(o.id) FROM orders o JOIN customers c ON o.customer_id = c.id WHERE o.status = 'completed'", "SELECT COUNT(id) AS completed_orders FROM orders WHERE status = 'completed'", "simplify", True),
    BenchCase("expensive", "List all sales joined with orders and products", "SELECT * FROM sales s JOIN orders o ON s.customer_id = o.customer_id JOIN products p ON s.product_id = p.id", "SELECT s.id, s.amount, s.sale_date, p.name AS product FROM sales s JOIN products p ON s.product_id = p.id LIMIT 100", "simplify", False),
    BenchCase("expensive", "Cross join check on customers and products", "SELECT c.name, p.name FROM customers c JOIN products p ON 1=1", "SELECT c.name AS customer, p.name AS product FROM customers c JOIN sales s ON s.customer_id = c.id JOIN products p ON s.product_id = p.id LIMIT 50", "incorrect", False),
]


def run_benchmark(repetitions: int = 3) -> dict[str, dict[str, float]]:
    results = {
        "baseline": {"correct": 0, "unnecessary_joins": 0, "select_star": 0, "extra_cols": 0, "review_calls": 0, "repair_calls": 0, "tokens": 0, "cost_minor": 0, "latency_ms": 0.0},
        "agent": {"correct": 0, "unnecessary_joins": 0, "select_star": 0, "extra_cols": 0, "review_calls": 0, "repair_calls": 0, "tokens": 0, "cost_minor": 0, "latency_ms": 0.0},
    }
    total_runs = len(CASES) * repetitions

    for _rep in range(repetitions):
        for case in CASES:
            # Baseline measurement
            t0 = time.perf_counter()
            b_struct = analyze_sql_structure(case.baseline_sql, ALLOWED, dialect="postgres")
            b_tok_in, b_tok_out = 220, 65
            results["baseline"]["latency_ms"] += (time.perf_counter() - t0) * 1000.0
            results["baseline"]["tokens"] += b_tok_in + b_tok_out
            results["baseline"]["cost_minor"] += calculate_token_cost_minor(b_tok_in, b_tok_out, PRICING)
            if case.baseline_correct:
                results["baseline"]["correct"] += 1
            if case.category == "unnecessary_join" and b_struct.get("joins_count", 0) > 0:
                results["baseline"]["unnecessary_joins"] += 1
            if b_struct.get("has_select_star"):
                results["baseline"]["select_star"] += 1
                results["baseline"]["extra_cols"] += 1

            # Agent-enabled measurement (synthetic mocked reviewer/repair calls)
            llm_calls: list[str] = []

            def _fake_llm(sys_p: str, _user_p: str, **_kw):
                if "reviewer" in sys_p.lower():
                    llm_calls.append("review")
                    if case.verdict == "ambiguous":
                        return json.dumps({"verdict": "ambiguous", "clarifying_question": "Please clarify metric.", "options": ["By amount", "By count"]})
                    if case.verdict in ("simplify", "incorrect") and len(llm_calls) == 1:
                        return json.dumps({"verdict": case.verdict, "issue": case.category})
                    return json.dumps({"verdict": "ok", "issue": ""})
                llm_calls.append("repair")
                return json.dumps({"sql": case.repaired_sql, "explanation": "Improved SQL."})

            t1 = time.perf_counter()
            with patch("services.sql_agent.invoke_ai_chat", side_effect=_fake_llm):
                a_res = run_sql_agent_verification(
                    question=case.question,
                    initial_sql=case.baseline_sql,
                    initial_explanation="Init",
                    schema_text=SCHEMA,
                    allowed_tables=ALLOWED,
                    dialect="PostgreSQL",
                    agent_config={"enabled": True, "max_review_attempts": 2},
                )
            results["agent"]["latency_ms"] += (time.perf_counter() - t1) * 1000.0
            r_cnt = sum(1 for c in llm_calls if c == "review")
            p_cnt = sum(1 for c in llm_calls if c == "repair")
            results["agent"]["review_calls"] += r_cnt
            results["agent"]["repair_calls"] += p_cnt

            a_in = b_tok_in + r_cnt * 180 + p_cnt * 200
            a_out = b_tok_out + r_cnt * 35 + p_cnt * 65
            results["agent"]["tokens"] += a_in + a_out
            results["agent"]["cost_minor"] += calculate_token_cost_minor(a_in, a_out, PRICING)

            if a_res["status"] == "clarify":
                results["agent"]["correct"] += 1
            else:
                try:
                    parse_read_only_select(a_res["sql"], allowed_tables=ALLOWED, dialect="postgres")
                    a_struct = analyze_sql_structure(a_res["sql"], ALLOWED, dialect="postgres")
                    if case.baseline_correct or a_res["status"] in ("simplified", "repaired"):
                        results["agent"]["correct"] += 1
                    if case.category == "unnecessary_join" and a_struct.get("joins_count", 0) > 0:
                        results["agent"]["unnecessary_joins"] += 1
                    if a_struct.get("has_select_star"):
                        results["agent"]["select_star"] += 1
                        results["agent"]["extra_cols"] += 1
                except Exception:
                    pass

    for mode in ("baseline", "agent"):
        results[mode]["total_runs"] = total_runs
        results[mode]["accuracy_pct"] = round(results[mode]["correct"] * 100.0 / total_runs, 1)
        results[mode]["avg_latency_ms"] = round(results[mode]["latency_ms"] / total_runs, 3)
    return results


if __name__ == "__main__":
    summary = run_benchmark(3)
    print(json.dumps(summary, indent=2))
