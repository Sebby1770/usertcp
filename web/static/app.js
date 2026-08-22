const STEPS = [
  {
    title: "LISTEN",
    fn: "tcp_listen()",
    note: "Passive open. HTTP and echo register here. No TCB yet — just a port.",
    tcb: { state: "LISTEN", snd_una: "—", snd_nxt: "—", rcv_nxt: "—", cwnd: "—" },
  },
  {
    title: "SYN arrives → SYN_RCVD",
    fn: "tcp_input() / conn_alloc()",
    note: "Bare SYN to a listening port allocates a TCB, sets irs/rcv_nxt, emits SYN-ACK with MSS.",
    tcb: { state: "SYN_RCVD", snd_una: "ISS", snd_nxt: "ISS+1", rcv_nxt: "IRS+1", cwnd: "10·MSS" },
  },
  {
    title: "Handshake ACK → ESTABLISHED",
    fn: "segment_arrives() + on_accept / tcp_accept()",
    note: "Final ACK completes the three-way handshake. HTTP fires on_accept; a NULL listener waits for tcp_accept().",
    tcb: { state: "ESTABLISHED", snd_una: "ISS+1", snd_nxt: "ISS+1", rcv_nxt: "IRS+1", cwnd: "14000" },
  },
  {
    title: "Data + sliding window",
    fn: "tcp_send() / tcp_output_data()",
    note: "App bytes sit in sndbuf. Flight is min(cwnd, peer rwnd). OOO segments wait in an 8-slot queue.",
    tcb: { state: "ESTABLISHED", snd_una: "1000", snd_nxt: "2400", rcv_nxt: "5000", cwnd: "14000" },
  },
  {
    title: "3 dup ACKs → Reno fast recovery",
    fn: "cc_on_dup_ack()",
    note: "ssthresh = max(flight/2, 2·MSS), cwnd = ssthresh + 3·MSS, retransmit snd_una.",
    tcb: { state: "ESTABLISHED", snd_una: "1000", snd_nxt: "2400", rcv_nxt: "5000", cwnd: "ssthresh+3MSS" },
  },
  {
    title: "FIN dance → TIME_WAIT",
    fn: "tcp_close() / TIME_WAIT timer",
    note: "Active close sends FIN after buffered data. 2·MSL is shortened to 10s so demos do not pile up TCBs.",
    tcb: { state: "TIME_WAIT", snd_una: "FIN+1", snd_nxt: "FIN+1", rcv_nxt: "peerFIN+1", cwnd: "hold" },
  },
];

const tcbEl = document.querySelector("#tcb");
const timeline = document.querySelector("#timeline");
const note = document.querySelector("#note");
let index = 0;

function render() {
  const step = STEPS[index];
  tcbEl.replaceChildren();
  for (const [key, value] of Object.entries(step.tcb)) {
    const dt = document.createElement("dt");
    const dd = document.createElement("dd");
    dt.textContent = key;
    dd.textContent = value;
    tcbEl.append(dt, dd);
  }
  [...timeline.children].forEach((li, i) => li.classList.toggle("active", i === index));
  note.textContent = `${step.fn} — ${step.note}`;
}

timeline.replaceChildren(
  ...STEPS.map((step, i) => {
    const li = document.createElement("li");
    const title = document.createElement("strong");
    const fn = document.createElement("code");
    title.textContent = step.title;
    fn.textContent = step.fn;
    li.append(title, document.createElement("br"), fn);
    li.addEventListener("click", () => {
      index = i;
      render();
    });
    return li;
  }),
);

document.querySelector("#next").addEventListener("click", () => {
  index = (index + 1) % STEPS.length;
  render();
});
document.querySelector("#reset").addEventListener("click", () => {
  index = 0;
  render();
});
render();
