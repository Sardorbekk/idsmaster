"""
WEEK 3: Live dashboard of the AI intrusion detection and prevention system.

Run:
  .\\venv\\Scripts\\streamlit.exe run app.py
Then the browser opens at http://localhost:8501
"""
import altair as alt
import pandas as pd
import streamlit as st

from ids_system.engine import IDSEngine
from ids_system.responder import Policy, is_admin
from ids_system.simulator import TrafficSimulator

st.set_page_config(page_title="AI-IDS: network attack detection", layout="wide")
HISTORY = 120
COLORS = {"Allowed": "#1D9E75", "Alert": "#EF9F27", "Blocked / dropped": "#E24B4A"}


def new_engine(mode, auto):
    sim = TrafficSimulator(auto_attacks=auto)
    return IDSEngine(mode=mode, policy=Policy(block_minutes=2), simulator=sim)


def reset_state():
    ss.running, ss.history, ss.alerts = False, [], pd.DataFrame()
    ss.totals = {"flows": 0, "attack_flows": 0, "stopped_attack": 0, "normal": 0,
                 "normal_flagged": 0, "by_class": {}}


ss = st.session_state
if "engine" not in ss:
    with st.spinner("Loading AI models ..."):
        ss.engine = new_engine("simulate", True)
    reset_state()
ss.setdefault("speed", 1)

# ---------------- sidebar (controls) ----------------
with st.sidebar:
    st.header("Control panel")
    c1, c2 = st.columns(2)
    if c1.button("Pause" if ss.running else "Start", type="primary", use_container_width=True):
        ss.running = not ss.running
        st.rerun()
    if c2.button("Reset", use_container_width=True):
        ss.engine.shutdown()
        ss.engine = new_engine(ss.engine.responder.fw.mode, ss.engine.sim.auto_attacks)
        reset_state()
        st.rerun()
    ss.speed = st.slider("Simulated seconds per update", 1, 5, ss.speed)
    ss.engine.sim.auto_attacks = st.toggle("Random attacks", value=ss.engine.sim.auto_attacks)

    st.subheader("Launch an attack")
    cols = st.columns(2)
    for i, a in enumerate(ss.engine.sim.attack_types):
        if cols[i % 2].button(a, use_container_width=True, key=f"launch_{a}"):
            ss.engine.sim.launch(a, duration=15)
            ss.running = True

    st.subheader("Firewall")
    if ss.engine.responder.fw.mode == "simulate":
        st.write("Mode: **simulate**. Safe: nothing on this PC changes.")
        if is_admin():
            with st.expander("Enforce mode (test lab only)"):
                st.caption("Creates real Windows Firewall rules for attacker IPs. "
                           "They are removed on Reset or when the block expires.")
                if st.button("Switch to enforce mode"):
                    ss.engine.shutdown()
                    ss.engine = new_engine("enforce", ss.engine.sim.auto_attacks)
                    reset_state()
                    st.rerun()
        else:
            st.caption("Enforce mode needs PowerShell started as administrator.")
    else:
        st.write("Mode: **enforce**. Windows Firewall rules are created.")


# ---------------- live part (refreshes every second) ----------------
def live_view():
    eng = ss.engine
    if ss.running:
        for _ in range(ss.speed):
            ev = eng.step()
            t = ss.totals
            live = ev[ev["action"] != "DROPPED"]
            is_att = ev["true_label"] != "Normal"
            t["flows"] += len(ev)
            t["attack_flows"] += int(is_att.sum())
            t["stopped_attack"] += int((is_att & (ev["action"] != "ALLOW")).sum())
            t["normal"] += int((~is_att).sum())
            t["normal_flagged"] += int((~is_att & (ev["action"] != "ALLOW")).sum())
            for c, n in live.loc[live["predicted"] != "Normal", "predicted"].value_counts().items():
                t["by_class"][c] = t["by_class"].get(c, 0) + int(n)
            ss.history.append({"time": ev["time"].iloc[0],
                               "Allowed": int((ev["action"] == "ALLOW").sum()),
                               "Alert": int((ev["action"] == "ALERT").sum()),
                               "Blocked / dropped": int(ev["action"].isin(["BLOCK", "DROPPED"]).sum())})
            ss.history = ss.history[-HISTORY:]
            new = ev[ev["action"].isin(["ALERT", "BLOCK"])]
            if len(new):
                ss.alerts = pd.concat([new, ss.alerts]).head(200)

    st.title("AI network attack detection and prevention")
    active = eng.sim.campaigns
    st.caption(f"Simulated time: {eng.sim.tick} s   |   "
               + (f"Attack in progress: {', '.join(active)}" if active else "No attack in progress")
               + ("   |   RUNNING" if ss.running else "   |   PAUSED"))

    t = ss.totals
    m = st.columns(5)
    m[0].metric("Flows analyzed", f"{t['flows']:,}")
    m[1].metric("Attacks stopped",
                f"{t['stopped_attack'] / t['attack_flows'] * 100:.1f}%" if t["attack_flows"] else "-",
                help="Attack flows that were alerted, blocked or dropped")
    m[2].metric("IPs blocked", len(eng.responder.blocked))
    m[3].metric("Alerts", f"{len(ss.alerts):,}")
    m[4].metric("Normal flagged",
                f"{t['normal_flagged'] / t['normal'] * 100:.2f}%" if t["normal"] else "-",
                help="Share of normal traffic that got an alert (false alarms)")

    if ss.history:
        st.subheader("Traffic per second")
        h = pd.DataFrame(ss.history).melt("time", var_name="Action", value_name="Flows")
        chart = (alt.Chart(h).mark_area(opacity=0.85)
                 .encode(x=alt.X("time:Q", title="Simulated time (s)"),
                         y=alt.Y("Flows:Q", stack=True),
                         color=alt.Color("Action:N", scale=alt.Scale(domain=list(COLORS),
                                                                     range=list(COLORS.values())),
                                         legend=alt.Legend(orient="bottom", title=None)))
                 .properties(height=260))
        st.altair_chart(chart, use_container_width=True)

    left, right = st.columns([3, 2])
    with left:
        st.subheader("Blocked IP addresses")
        b = eng.responder.blocked
        if b:
            now = eng.sim.tick
            st.dataframe(pd.DataFrame([{"IP": ip, "Reason": v["reason"],
                                        "Blocked at (s)": int(v["since"]),
                                        "Unblock in (s)": int(v["until"] - now)}
                                       for ip, v in b.items()]),
                         hide_index=True, use_container_width=True, height=260)
        else:
            st.info("No IP is blocked.")
    with right:
        st.subheader("Attacks detected")
        if t["by_class"]:
            s = pd.DataFrame({"Attack": list(t["by_class"]), "Flows": list(t["by_class"].values())})
            bars = (alt.Chart(s).mark_bar(color="#E24B4A")
                    .encode(y=alt.Y("Attack:N", sort="-x", title=None), x="Flows:Q")
                    .properties(height=260))
            st.altair_chart(bars, use_container_width=True)
        else:
            st.info("No attacks detected yet.")

    st.subheader("Latest alerts, with the AI's explanation")
    if len(ss.alerts):
        view = ss.alerts.head(40).copy()
        view["confidence"] = (view["confidence"] * 100).round(1).astype(str) + "%"
        view["anomaly_score"] = view["anomaly_score"].round(2)
        view = view.rename(columns={"time": "Time (s)", "src_ip": "Source IP", "action": "Action",
                                    "predicted": "AI says", "confidence": "Confidence",
                                    "anomaly_score": "Anomaly score", "reason": "Reason",
                                    "why": "Why (top features)", "true_label": "Real label"})
        st.dataframe(view[["Time (s)", "Action", "Source IP", "AI says", "Confidence",
                           "Anomaly score", "Reason", "Why (top features)", "Real label"]],
                     hide_index=True, use_container_width=True)
    else:
        st.info("Press Start, then launch an attack from the control panel.")


st.fragment(run_every=1.0 if ss.running else None)(live_view)()
