/*
 * Live SVG renderer for the authentication automaton.
 *
 * The states and transitions are NOT hard-coded here: they come from the
 * server (/api/fsm), which serialises the transition table δ in
 * backend/automata.py. This file only knows where to place each node and how
 * to bend a few edges so the drawing is readable. Every highlight and
 * animation is driven by transitions the server reports after it has fired
 * them.
 */
(function (global) {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const R = 50; // node radius

  // Node placement on a 1000 x 560 canvas.
  const LAYOUT = {
    IDLE: [80, 170],
    OTP_GENERATED: [270, 170],
    OTP_ENTERED: [480, 170],
    VALIDATING: [690, 170],
    AUTHENTICATED: [900, 170],
    OTP_EXPIRED: [375, 395],
    INVALID_OTP: [690, 395],
    LOCKED: [900, 395],
  };

  // Colour family for each state when it is the current state.
  const TONE = {
    AUTHENTICATED: "success",
    INVALID_OTP: "danger",
    LOCKED: "danger",
    OTP_EXPIRED: "warning",
  };

  // Drawing hints per edge ("FROM>TO"). Anything not listed is drawn straight.
  const EDGE_STYLE = {
    "IDLE>OTP_GENERATED": { label: [0, -10] },
    "OTP_GENERATED>OTP_ENTERED": { bend: -26 },
    "OTP_ENTERED>OTP_GENERATED": { bend: -26 },
    "OTP_ENTERED>VALIDATING": { label: [0, -10] },
    "VALIDATING>AUTHENTICATED": { label: [0, -10] },
    "VALIDATING>INVALID_OTP": { label: [10, 4, "start"] },
    "INVALID_OTP>OTP_ENTERED": { label: [8, 10, "start"] },
    "INVALID_OTP>LOCKED": { label: [0, -10] },
    "OTP_GENERATED>OTP_EXPIRED": { bend: 24 },
    "OTP_EXPIRED>OTP_GENERATED": { bend: 24 },
    "OTP_ENTERED>OTP_EXPIRED": { label: [10, 6, "start"] },
    "OTP_GENERATED>OTP_GENERATED": { loop: true },
    "AUTHENTICATED>IDLE": {
      custom: (a, b) => {
        const s = [a[0], a[1] - R], e = [b[0], b[1] - R];
        return `M ${s[0]} ${s[1]} C ${s[0] - 20} 0, ${e[0] + 20} 0, ${e[0]} ${e[1] - 2}`;
      },
      label: [0, -8],
    },
    "LOCKED>OTP_GENERATED": {
      custom: (a, b) => {
        const s = [a[0], a[1] + R];
        const ang = (135 * Math.PI) / 180; // enter S1 from its lower-left
        const e = [b[0] + Math.cos(ang) * (R + 2), b[1] + Math.sin(ang) * (R + 2)];
        return `M ${s[0]} ${s[1]} C 960 605, 80 605, ${e[0]} ${e[1]}`;
      },
      label: [0, -8],
    },
  };

  const reduceMotion =
    global.matchMedia && global.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function el(name, attrs, parent) {
    const node = document.createElementNS(SVG_NS, name);
    if (attrs) for (const k in attrs) node.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(node);
    return node;
  }

  function unit(dx, dy) {
    const len = Math.hypot(dx, dy) || 1;
    return [dx / len, dy / len];
  }

  function edgePath(from, to, style) {
    const a = LAYOUT[from], b = LAYOUT[to];
    if (style.custom) return { d: style.custom(a, b) };

    if (style.loop) {
      const t1 = (-118 * Math.PI) / 180, t2 = (-62 * Math.PI) / 180;
      const s = [a[0] + Math.cos(t1) * R, a[1] + Math.sin(t1) * R];
      const e = [a[0] + Math.cos(t2) * (R + 2), a[1] + Math.sin(t2) * (R + 2)];
      return {
        d: `M ${s[0]} ${s[1]} C ${s[0] - 30} ${s[1] - 62}, ${e[0] + 30} ${e[1] - 62}, ${e[0]} ${e[1]}`,
      };
    }

    const [ux, uy] = unit(b[0] - a[0], b[1] - a[1]);
    if (style.bend) {
      // Quadratic curve: control point pushed sideways from the midpoint.
      const mx = (a[0] + b[0]) / 2, my = (a[1] + b[1]) / 2;
      const nx = -uy, ny = ux;
      const c = [mx + nx * style.bend * 2, my + ny * style.bend * 2];
      const [sx, sy] = unit(c[0] - a[0], c[1] - a[1]);
      const [ex, ey] = unit(c[0] - b[0], c[1] - b[1]);
      const s = [a[0] + sx * R, a[1] + sy * R];
      const e = [b[0] + ex * (R + 2), b[1] + ey * (R + 2)];
      const labelDir = unit(nx * style.bend, ny * style.bend);
      return {
        d: `M ${s[0]} ${s[1]} Q ${c[0]} ${c[1]} ${e[0]} ${e[1]}`,
        autoLabel: [labelDir[0] * 12, labelDir[1] * 12 + 4],
      };
    }

    const s = [a[0] + ux * R, a[1] + uy * R];
    const e = [b[0] - ux * (R + 2), b[1] - uy * (R + 2)];
    return { d: `M ${s[0]} ${s[1]} L ${e[0]} ${e[1]}` };
  }

  class AutomatonView {
    constructor(svg) {
      this.svg = svg;
      this.nodes = {};
      this.edges = {};
      this.current = null;
      this.queue = Promise.resolve();
    }

    render(def) {
      const svg = this.svg;
      while (svg.firstChild) svg.removeChild(svg.firstChild);

      // Arrowhead markers, one per colour.
      const defs = el("defs", null, svg);
      ["base", "active", "success", "warning", "danger", "trail"].forEach((tone) => {
        const m = el("marker", {
          id: "arrow-" + tone, viewBox: "0 0 10 10", refX: "9", refY: "5",
          markerWidth: "9", markerHeight: "9", markerUnits: "userSpaceOnUse",
          orient: "auto-start-reverse",
        }, defs);
        el("path", { d: "M 0 0 L 10 5 L 0 10 z", class: "arrow-head arrow-" + tone }, m);
      });

      const gEdges = el("g", { class: "edges" }, svg);
      const gLabels = el("g", { class: "edge-labels" }, svg);
      const gNodes = el("g", { class: "nodes" }, svg);

      // Group transitions by (from, to) so parallel events share one arrow.
      const grouped = {};
      def.transitions.forEach((t) => {
        const key = t.from + ">" + t.to;
        (grouped[key] = grouped[key] || { from: t.from, to: t.to, labels: [], events: [] });
        grouped[key].labels.push(t.label);
        grouped[key].events.push(t.event);
      });

      Object.values(grouped).forEach((g) => {
        if (!LAYOUT[g.from] || !LAYOUT[g.to]) return;
        const key = g.from + ">" + g.to;
        const style = EDGE_STYLE[key] || {};
        const geo = edgePath(g.from, g.to, style);
        const path = el("path", {
          d: geo.d, class: "edge", "marker-end": "url(#arrow-base)",
          "data-key": key,
        }, gEdges);
        const title = el("title", null, path);
        title.textContent = `δ(${g.from}, ${g.events.join(" | ")}) = ${g.to}`;

        const len = path.getTotalLength();
        const mid = path.getPointAtLength(len / 2);
        const off = style.label || geo.autoLabel || [0, -8];
        const text = el("text", {
          x: mid.x + off[0], y: mid.y + off[1],
          class: "edge-label", "text-anchor": off[2] || "middle",
        }, gLabels);
        text.textContent = g.labels.join(" / ");
        this.edges[key] = { path, text, len };
      });

      // Initial-state arrow (q0) pointing into IDLE.
      const [ix, iy] = LAYOUT[def.initial];
      el("path", {
        d: `M ${ix} ${iy + R + 46} L ${ix} ${iy + R + 4}`, class: "edge edge-start",
        "marker-end": "url(#arrow-base)",
      }, gEdges);
      el("text", { x: ix, y: iy + R + 60, class: "edge-label", "text-anchor": "middle" }, gLabels)
        .textContent = "start";

      def.states.forEach((s) => {
        const pos = LAYOUT[s.name];
        if (!pos) return;
        const g = el("g", {
          class: "node", transform: `translate(${pos[0]} ${pos[1]})`,
          "data-state": s.name, "data-tone": TONE[s.name] || "active",
        }, gNodes);
        const title = el("title", null, g);
        title.textContent = `${s.code} ${s.name}: ${s.description}`;
        el("circle", { r: R + 8, class: "node-halo" }, g);
        el("circle", { r: R, class: "node-ring" }, g);
        if (s.accepting) el("circle", { r: R - 6, class: "node-ring node-ring-inner" }, g);
        el("text", { y: -6, class: "node-code", "text-anchor": "middle" }, g).textContent = s.code;
        el("text", { y: 12, class: "node-name", "text-anchor": "middle" }, g).textContent = s.name;
        this.nodes[s.name] = g;
      });

      this.token = el("circle", { r: 7, class: "token", visibility: "hidden" }, svg);
    }

    setState(state) {
      Object.values(this.nodes).forEach((n) => n.classList.remove("is-current"));
      const node = this.nodes[state];
      if (node) node.classList.add("is-current");
      this.current = state;
    }

    clearTrail() {
      Object.values(this.edges).forEach((e) => {
        e.path.classList.remove("is-active", "is-trail");
        e.text.classList.remove("is-active", "is-trail");
        e.path.setAttribute("marker-end", "url(#arrow-base)");
        e.path.removeAttribute("data-tone");
      });
      Object.values(this.nodes).forEach((n) => n.classList.remove("is-visited"));
    }

    /** Animate a list of server transitions in order. Returns a promise. */
    play(transitions, onStep) {
      this.queue = this.queue.then(() => this._play(transitions, onStep));
      return this.queue;
    }

    async _play(transitions, onStep) {
      if (!transitions || !transitions.length) return;
      this.clearTrail();
      for (const t of transitions) {
        const key = t.from + ">" + t.to;
        const edge = this.edges[key];
        const tone = TONE[t.to] || "active";
        if (this.nodes[t.from]) this.nodes[t.from].classList.add("is-visited");
        if (edge) {
          edge.path.classList.add("is-active");
          edge.text.classList.add("is-active");
          edge.path.setAttribute("data-tone", tone);
          edge.path.setAttribute("marker-end", `url(#arrow-${tone})`);
          await this._moveToken(edge, tone);
          edge.path.classList.remove("is-active");
          edge.text.classList.remove("is-active");
          edge.path.classList.add("is-trail");
          edge.text.classList.add("is-trail");
        }
        this.setState(t.to);
        if (onStep) onStep(t);
        await wait(reduceMotion ? 0 : 260);
      }
    }

    _moveToken(edge, tone) {
      const duration = reduceMotion ? 0 : 620;
      const token = this.token;
      token.setAttribute("data-tone", tone);
      token.setAttribute("visibility", "visible");
      return new Promise((resolve) => {
        const start = performance.now();
        const step = (now) => {
          const k = duration ? Math.min(1, (now - start) / duration) : 1;
          const eased = k < 0.5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
          const p = edge.path.getPointAtLength(edge.len * eased);
          token.setAttribute("cx", p.x);
          token.setAttribute("cy", p.y);
          if (k < 1) requestAnimationFrame(step);
          else {
            token.setAttribute("visibility", "hidden");
            resolve();
          }
        };
        requestAnimationFrame(step);
      });
    }
  }

  function wait(ms) {
    return new Promise((r) => setTimeout(r, ms));
  }

  global.AutomatonView = AutomatonView;
  global.AutomatonTone = TONE;
})(window);
