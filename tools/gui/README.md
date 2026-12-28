# Scenarios of each part

`tools/gui_check.mjs` runs these after its own. Each file exports a function that is
given what the scenarios there share:

```js
export default ({ scenario, assert, openProgram, ask1 }) => {
  scenario("labels.add", async (p) => {
    await openProgram(p, "main");
    // ...
  });
};
```

`node tools/gui_check.mjs labels.add` runs one. A feature names it as its test with
`gui:labels.add`.
