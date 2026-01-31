import { useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { ChevronDown, AlertTriangle, Shield, Info, ExternalLink } from 'lucide-react'

function ThreatTable({ threats }) {
  const [expandedId, setExpandedId] = useState(null)
  const [filter, setFilter] = useState('ALL')

  const filteredThreats = filter === 'ALL' 
    ? threats 
    : threats.filter(t => t.severity === filter)

  const getSeverityIcon = (severity) => {
    switch (severity) {
      case 'CRITICAL': return <AlertTriangle className="w-5 h-5 text-red-500" />
      case 'HIGH': return <AlertTriangle className="w-5 h-5 text-orange-500" />
      case 'MEDIUM': return <Info className="w-5 h-5 text-yellow-500" />
      default: return <Shield className="w-5 h-5 text-green-500" />
    }
  }

  const getSeverityClass = (severity) => {
    switch (severity) {
      case 'CRITICAL': return 'severity-critical'
      case 'HIGH': return 'severity-high'
      case 'MEDIUM': return 'severity-medium'
      default: return 'severity-low'
    }
  }

  const severityCounts = {
    ALL: threats.length,
    CRITICAL: threats.filter(t => t.severity === 'CRITICAL').length,
    HIGH: threats.filter(t => t.severity === 'HIGH').length,
    MEDIUM: threats.filter(t => t.severity === 'MEDIUM').length,
    LOW: threats.filter(t => t.severity === 'LOW').length,
  }

  return (
    <div className="space-y-4">
      {/* Filter Tabs */}
      <div className="flex flex-wrap gap-2">
        {Object.entries(severityCounts).map(([sev, count]) => (
          <button
            key={sev}
            onClick={() => setFilter(sev)}
            className={`
              px-4 py-2 rounded-lg font-medium text-sm transition-all duration-200
              ${filter === sev 
                ? 'bg-white/20 text-white' 
                : 'bg-white/5 text-gray-400 hover:bg-white/10 hover:text-white'
              }
            `}
          >
            {sev}
            <span className="ml-2 px-2 py-0.5 bg-white/10 rounded-full text-xs">
              {count}
            </span>
          </button>
        ))}
      </div>

      {/* Threat List */}
      <div className="space-y-3">
        <AnimatePresence>
          {filteredThreats.map((threat, index) => (
            <motion.div
              key={threat.id + index}
              initial={{ opacity: 0, y: 20 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -20 }}
              transition={{ delay: index * 0.05 }}
              className="card overflow-hidden"
            >
              {/* Header */}
              <button
                onClick={() => setExpandedId(expandedId === threat.id ? null : threat.id)}
                className="w-full flex items-center gap-4 p-4 text-left"
              >
                {getSeverityIcon(threat.severity)}
                
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-3 mb-1">
                    <span className={`px-2 py-0.5 rounded text-xs font-medium border ${getSeverityClass(threat.severity)}`}>
                      {threat.severity}
                    </span>
                    <span className="text-gray-400 text-sm">{threat.id}</span>
                  </div>
                  <h3 className="text-white font-medium truncate">{threat.title}</h3>
                </div>

                <div className="flex items-center gap-4">
                  <div className="text-right hidden sm:block">
                    <p className="text-2xl font-bold text-white">{threat.cvss_score}</p>
                    <p className="text-xs text-gray-400">CVSS</p>
                  </div>
                  <motion.div
                    animate={{ rotate: expandedId === threat.id ? 180 : 0 }}
                    transition={{ duration: 0.2 }}
                  >
                    <ChevronDown className="w-5 h-5 text-gray-400" />
                  </motion.div>
                </div>
              </button>

              {/* Expanded Content */}
              <AnimatePresence>
                {expandedId === threat.id && (
                  <motion.div
                    initial={{ height: 0, opacity: 0 }}
                    animate={{ height: 'auto', opacity: 1 }}
                    exit={{ height: 0, opacity: 0 }}
                    transition={{ duration: 0.3 }}
                    className="border-t border-white/10"
                  >
                    <div className="p-4 space-y-4">
                      {/* Description */}
                      <div>
                        <h4 className="text-sm font-medium text-gray-400 mb-2">Description</h4>
                        <p className="text-white">{threat.description}</p>
                      </div>

                      {/* Evidence */}
                      <div>
                        <h4 className="text-sm font-medium text-gray-400 mb-2">Evidence</h4>
                        <div className="bg-slate-950 rounded-lg p-3 font-mono text-sm text-gray-300 overflow-x-auto">
                          {threat.evidence && Object.entries(threat.evidence).map(([key, value]) => (
                            <div key={key}>
                              <span className="text-primary-400">{key}:</span>{' '}
                              <span className="text-green-400">{JSON.stringify(value)}</span>
                            </div>
                          ))}
                        </div>
                      </div>

                      {/* Location */}
                      <div>
                        <h4 className="text-sm font-medium text-gray-400 mb-2">Location</h4>
                        <p className="text-white">
                          Service: <span className="text-primary-400">{threat.location?.service || 'N/A'}</span>
                          {threat.location?.line && (
                            <>, Line: <span className="text-primary-400">{threat.location.line}</span></>
                          )}
                        </p>
                      </div>

                      {/* Remediation */}
                      <div className="bg-green-500/5 border border-green-500/20 rounded-lg p-4">
                        <h4 className="text-sm font-medium text-green-400 mb-2">Remediation</h4>
                        <p className="text-white">{threat.remediation}</p>
                      </div>

                      {/* CWE Link */}
                      {threat.cwe_id && (
                        <a
                          href={`https://cwe.mitre.org/data/definitions/${threat.cwe_id.replace('CWE-', '')}.html`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-2 text-primary-400 hover:text-primary-300 transition-colors"
                        >
                          <ExternalLink className="w-4 h-4" />
                          View {threat.cwe_id} on MITRE
                        </a>
                      )}
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </motion.div>
          ))}
        </AnimatePresence>

        {filteredThreats.length === 0 && (
          <div className="text-center py-12 text-gray-400">
            <Shield className="w-12 h-12 mx-auto mb-4 text-green-500" />
            <p>No threats found in this category</p>
          </div>
        )}
      </div>
    </div>
  )
}

export default ThreatTable
