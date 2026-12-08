# Credits

## 3D models (CC-BY-4.0)

| File | Title | Author | Source | License |
|---|---|---|---|---|
| `web/assets/exterior.glb` | The Simpsons House | Eduardo Godoy | https://sketchfab.com/3d-models/the-simpsons-house-29b8c62fc3534151805a9c0a7961d836 | [CC-BY-4.0](http://creativecommons.org/licenses/by/4.0/) |
| `web/assets/interior.glb` | Simpsons Family House – Full Interior | AiCherry | https://sketchfab.com/3d-models/simpsons-family-house-full-interior-9e6ac6c4497f49c7a4f922575a665f70 | [CC-BY-4.0](http://creativecommons.org/licenses/by/4.0/) |

Changes we made at load time (no file is modified): the interior's character
portrait textures are replaced with a plain color, the front and back doors are
re-pivoted on their hinges, and we add our own garage-door panel, alarm beacon,
room lights and labels.

The CC-BY license covers the modelers' work. The underlying house design and the
characters belong to their rights holders, which is why the repository is private,
the character textures are removed, and the app is only used inside the course
sandbox. See the Governance section of the report.

## Libraries

- [three.js](https://threejs.org) 0.170.0 (MIT): vendored in `web/vendor/three/` (license included) so the demo works offline; only the core build and the addons the app imports are copied.
- `seclab` — course harness from `aproano2/cmp-5006E-fall26`.
