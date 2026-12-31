import { useState } from 'react'
import { ReactFlow, Background, Controls } from '@xyflow/react'

export default function ThreatMap({ intel }) {
  const [picked, setPicked] = useState(null)
  const count = {}
  const nodes = intel.graph.nodes.map((n) => {
    const row = count[n.type] || 0
    count[n.type] = row + 1
    const isIndicator = n.type !== 'item'
    return {
      id: n.id,
      position: { x: isIndicator ? 360 : 0, y: row * 90 },
      data: { label: n.label },
      className: isIndicator ? 'domain' : n.risk >= 50 ? 'risky' : n.risk >= 25 ? 'warn' : 'calm',
      sourcePosition: isIndicator ? 'left' : 'right',
      targetPosition: isIndicator ? 'left' : 'right',
    }
  })
  const edges = intel.graph.edges.map((e) => {
    const firstIsItem = intel.graph.nodes.find((n) => n.id === e.source)?.type === 'item'
    const [source, target] = firstIsItem ? [e.source, e.target] : [e.target, e.source]
    return { id: `${source}-${target}-${e.relationship || e.label}`, source, target, label: e.label }
  })
  const connected = picked && edges.filter((e) => e.source === picked.id || e.target === picked.id)
    .map((e) => {
      const other = intel.graph.nodes.find((n) => n.id === (e.source === picked.id ? e.target : e.source))
      const raw = intel.graph.edges.find((x) => (x.source === e.source && x.target === e.target) || (x.source === e.target && x.target === e.source))
      return { id: other.id, label: other.label, why: raw?.explanation || '' }
    })

  return (<>
    <h2>Threat map</h2>
    <p>Items are on the left, shared indicators on the right. Select one to see its connections and why they exist.</p>
    <div className="map">
      <ReactFlow nodes={nodes} edges={edges} fitView onNodeClick={(_, n) => setPicked(n)}>
        <Background /><Controls showInteractive={false} />
      </ReactFlow>
    </div>
    {picked && (<div>
      <p><b>{picked.data.label}</b> connects to:</p>
      <ul>{connected.length ? connected.map((c) => <li key={c.id}>{c.label}{c.why ? ` - ${c.why}` : ''}</li>) : <li>nothing yet</li>}</ul>
    </div>)}
  </>)
}
