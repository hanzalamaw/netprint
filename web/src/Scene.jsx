import React, { useMemo, useRef, useState } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import { OrbitControls, Stars, Html, Line } from "@react-three/drei";
import * as THREE from "three";
import { CAT } from "./api.js";

function Shape({ cat }) {
  switch (cat) {
    case "smartphone": return <boxGeometry args={[0.5, 0.92, 0.1]} />;
    case "laptop": return <boxGeometry args={[0.95, 0.14, 0.65]} />;
    case "smart_tv": return <boxGeometry args={[1.25, 0.72, 0.08]} />;
    case "iot": return <icosahedronGeometry args={[0.38, 1]} />;
    default: return <dodecahedronGeometry args={[0.4, 0]} />;
  }
}

function Pulse({ from, to, color, speed, offset }) {
  const ref = useRef();
  useFrame(({ clock }) => {
    const t = (clock.elapsedTime * speed + offset) % 1;
    ref.current.position.lerpVectors(from, to, t);
    ref.current.scale.setScalar(0.5 + Math.sin(t * Math.PI) * 0.9);
  });
  return <mesh ref={ref}><sphereGeometry args={[0.07, 12, 12]} /><meshBasicMaterial color={color} /></mesh>;
}

function Node({ d, pos, gw, selected, alert, onSelect, maxPk }) {
  const grp = useRef(), ring = useRef();
  const color = CAT[d.category] || CAT.uncertain;
  const from = useMemo(() => new THREE.Vector3(...pos), [pos]);
  const speed = 0.12 + 0.5 * Math.min(1, d.packets / Math.max(1, maxPk));
  useFrame(({ clock }) => {
    const t = clock.elapsedTime;
    grp.current.position.y = pos[1] + Math.sin(t * 1.2 + pos[0]) * 0.12;
    grp.current.rotation.y = t * 0.4;
    grp.current.scale.setScalar(THREE.MathUtils.lerp(grp.current.scale.x, selected ? 1.35 : 1, 0.12));
    if (ring.current) { ring.current.rotation.z = t * 1.4; ring.current.material.opacity = 0.5 + Math.sin(t * 5) * 0.4; }
  });
  return (
    <>
      <Line points={[pos, gw]} color={color} transparent opacity={selected ? 0.8 : 0.28} lineWidth={selected ? 2 : 1} />
      {[0, 0.33, 0.66].map((o) => <Pulse key={o} from={from} to={new THREE.Vector3(...gw)} color={color} speed={speed} offset={o} />)}
      <group position={pos}>
        <group ref={grp} key={d.category} scale={[0.01, 0.01, 0.01]}
          onClick={(e) => { e.stopPropagation(); onSelect(d.mac); }}
          onPointerOver={() => (document.body.style.cursor = "pointer")}
          onPointerOut={() => (document.body.style.cursor = "")}>
          <mesh><Shape cat={d.category} /><meshStandardMaterial color={color} emissive={color} emissiveIntensity={selected ? 1.1 : 0.55} metalness={0.7} roughness={0.25} /></mesh>
          {d.category === "uncertain" && <mesh><Shape cat={d.category} /><meshBasicMaterial color={color} wireframe /></mesh>}
        </group>
        {(selected || alert) && (
          <mesh ref={ring} rotation={[Math.PI / 2, 0, 0]}>
            <torusGeometry args={[0.85, 0.025, 8, 48]} />
            <meshBasicMaterial color={alert ? "#ef4444" : color} transparent />
          </mesh>
        )}
        <Html center position={[0, -0.95, 0]} distanceFactor={11} zIndexRange={[4, 0]} style={{ pointerEvents: "none" }}>
          <div className={"tag" + (alert ? " alert" : "")} style={{ borderColor: color }}>
            <b>{d.name}</b><span>{Math.round(d.confidence * 100)}% · {d.category === "uncertain" ? (d.kind ? "likely " + d.kind : "identifying…") : d.category}</span>
          </div>
        </Html>
      </group>
    </>
  );
}

function Gateway({ name }) {
  const a = useRef(), b = useRef();
  useFrame(({ clock }) => { a.current.rotation.y = clock.elapsedTime * 0.3; a.current.rotation.x = clock.elapsedTime * 0.2; b.current.rotation.z = clock.elapsedTime * 0.5; });
  return (
    <group>
      <mesh ref={a}><icosahedronGeometry args={[0.95, 1]} /><meshBasicMaterial color="#fbbf24" wireframe /></mesh>
      <mesh><sphereGeometry args={[0.5, 32, 32]} /><meshStandardMaterial color="#fbbf24" emissive="#f59e0b" emissiveIntensity={1.4} /></mesh>
      <mesh ref={b} rotation={[Math.PI / 2.4, 0, 0]}><torusGeometry args={[1.35, 0.02, 8, 80]} /><meshBasicMaterial color="#fde68a" /></mesh>
      <pointLight color="#fbbf24" intensity={40} distance={14} />
      <Html center position={[0, -1.6, 0]} distanceFactor={11} zIndexRange={[4, 0]} style={{ pointerEvents: "none" }}><div className="tag gw"><b>{name || "Gateway"}</b><span>router / hotspot host</span></div></Html>
    </group>
  );
}

export default function Scene({ devices, gatewayName, selected, onSelect, alerts }) {
  const clients = devices.filter((d) => d.category !== "router/infra");
  const maxPk = Math.max(1, ...clients.map((d) => d.packets));
  const alertSet = new Set(alerts.map((a) => a.mac));
  const slots = useRef({});          // stable slot per device so nodes never jump when others join
  clients.forEach((d) => { if (!(d.mac in slots.current)) slots.current[d.mac] = Object.keys(slots.current).length; });
  const pos = (slot) => { const a = slot * 2.399 + 0.35, r = 4.2 + (slot % 3) * 1.15; return [Math.cos(a) * r, Math.sin(slot * 1.9) * 0.9, Math.sin(a) * r]; };
  return (
    <Canvas camera={{ position: [0, 4.5, 11], fov: 50 }} onPointerMissed={() => onSelect(null)} dpr={[1, 2]}>
      <ambientLight intensity={0.6} />
      <directionalLight position={[5, 8, 5]} intensity={1.4} />
      <Stars radius={60} depth={40} count={2500} factor={3} fade speed={1} />
      <gridHelper args={[40, 40, "#1e3a5f", "#0f1d33"]} position={[0, -2.6, 0]} />
      <Gateway name={gatewayName} />
      {clients.map((d) => (
        <Node key={d.mac} d={d} pos={pos(slots.current[d.mac])} gw={[0, 0, 0]} maxPk={maxPk}
          selected={selected === d.mac} alert={alertSet.has(d.mac)} onSelect={onSelect} />
      ))}
      <OrbitControls enableDamping autoRotate autoRotateSpeed={0.5} maxPolarAngle={Math.PI * 0.62} minDistance={5} maxDistance={22} />
    </Canvas>
  );
}
