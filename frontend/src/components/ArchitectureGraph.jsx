import { useEffect, useRef } from 'react'
import { DataSet, Network } from 'vis-network/standalone'
import { motion } from 'framer-motion'

function ArchitectureGraph({ architecture }) {
  const containerRef = useRef(null)
  const networkRef = useRef(null)

  useEffect(() => {
    if (!containerRef.current || !architecture) return

    const { nodes, edges } = architecture

    // Transform data for vis-network
    const visNodes = new DataSet(
      nodes.map(node => ({
        id: node.id,
        label: node.id,
        shape: node.node_type === 'service' ? 'box' : 
               node.node_type === 'network' ? 'ellipse' : 'cylinder',
        color: {
          background: node.exposed ? '#ef4444' : 
                      node.sensitivity === 'high' ? '#f97316' :
                      node.sensitivity === 'medium' ? '#eab308' : '#22c55e',
          border: '#ffffff',
          highlight: { background: '#6366f1', border: '#ffffff' }
        },
        font: { color: '#ffffff' },
        ...node
      }))
    )

    const visEdges = new DataSet(
      edges.map((edge, idx) => ({
        id: idx,
        from: edge.source,
        to: edge.target,
        arrows: 'to',
        color: edge.trust_boundary ? '#ef4444' : '#64748b',
        dashes: edge.relation === 'mounts',
        width: edge.trust_boundary ? 3 : 1,
        ...edge
      }))
    )

    const options = {
      layout: {
        hierarchical: false
      },
      physics: {
        stabilization: false,
        barnesHut: {
          gravitationalConstant: -2000,
          centralGravity: 0.3,
          springLength: 95,
          springConstant: 0.04,
          damping: 0.09
        }
      },
      interaction: {
        hover: true,
        tooltipDelay: 200
      },
      nodes: {
        borderWidth: 2,
        shadow: true
      },
      edges: {
        shadow: true,
        smooth: {
          type: 'continuous'
        }
      }
    }

    networkRef.current = new Network(containerRef.current, { nodes: visNodes, edges: visEdges }, options)

    return () => {
      if (networkRef.current) {
        networkRef.current.destroy()
      }
    }
  }, [architecture])

  if (!architecture) {
    return (
      <div className="card h-96 flex items-center justify-center text-gray-400">
        <p>Upload a file to see architecture visualization</p>
      </div>
    )
  }

  const { statistics } = architecture

  return (
    <div className="space-y-4">
      {/* Stats */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        {[
          { label: 'Services', value: statistics?.services || 0, color: 'bg-blue-500' },
          { label: 'Networks', value: statistics?.networks || 0, color: 'bg-purple-500' },
          { label: 'Volumes', value: statistics?.volumes || 0, color: 'bg-green-500' },
          { label: 'Exposed', value: statistics?.exposed_services || 0, color: 'bg-red-500' },
        ].map((stat, idx) => (
          <motion.div
            key={stat.label}
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: idx * 0.1 }}
            className="card p-4"
          >
            <div className={`w-2 h-2 rounded-full ${stat.color} mb-2`} />
            <p className="text-2xl font-bold text-white">{stat.value}</p>
            <p className="text-sm text-gray-400">{stat.label}</p>
          </motion.div>
        ))}
      </div>

      {/* Graph */}
      <div className="card p-0 overflow-hidden">
        <div className="p-4 border-b border-white/10">
          <h3 className="font-semibold text-white">Architecture Graph</h3>
          <p className="text-sm text-gray-400">
            Red = Exposed | Orange = Sensitive Data | Green = Internal
          </p>
        </div>
        <div 
          ref={containerRef} 
          className="h-96 bg-slate-950"
        />
      </div>

      {/* Legend */}
      <div className="flex flex-wrap gap-4 text-sm">
        {[
          { color: 'bg-red-500', label: 'Exposed to Internet' },
          { color: 'bg-orange-500', label: 'Sensitive Service' },
          { color: 'bg-yellow-500', label: 'Database' },
          { color: 'bg-green-500', label: 'Internal Service' },
          { color: 'bg-blue-500', label: 'Network' },
          { color: 'bg-gray-500', label: 'Volume' },
        ].map(item => (
          <div key={item.label} className="flex items-center gap-2">
            <div className={`w-3 h-3 rounded ${item.color}`} />
            <span className="text-gray-400">{item.label}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

export default ArchitectureGraph
