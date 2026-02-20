import escape from "escape-html";

app.get("/", (req, res) => {
  const name = escape(req.query.name || "");
  res.send(`<h1>${name}</h1>`);
});