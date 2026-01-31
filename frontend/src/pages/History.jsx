import { useState, useEffect } from 'react'
import { motion } from 'framer-motion'
import { useNavigate } from 'react-router-dom'
import Navbar from '../components/Navbar'
import axios from 'axios'
import { 
  Clock, 
  FileText, 
  AlertTriangle, 
  ChevronRight, 
  Trash2, 
  BarChart3,
  Calendar,
  Shield,
  Loader2,
  Download
} from 'lucide-react'

function History({ onLogout }) {
  const navigate = useNavigate()
  const [scans, setScans] = useState([])
  const [loading, setLoading] = useState(true)
  const [selectedScans, setSelectedScans] = useState([])
  const [compareMode, setCompareMode] = useState(false)
  const [deleteLoading, setDeleteLoading] = useState(null)
  const [pdfLoading, setPdfLoading] = useState(null)

  useEffect(() => {
    fetchHistory()
  }, [])

  const fetchHistory = async () => {
    try {
      const response = await axios.get('/api/history')
      setScans(response.data)
    } catch (error) {
      console.error('Failed to fetch history:', error)
    } finally {
      setLoading(false)
    }
  }

  const handleDelete = async (id) => {
    setDeleteLoading(id)
    try {
      await axios.delete(`/api/history/${id}`)
      setScans(scans.filter(scan => scan.id !== id))
      setSelectedScans(selectedScans.filter(s => s.id !== id))
    } catch (error) {
      console.error('Failed to delete scan:', error)
      alert('Failed to delete scan')
    } finally {
      setDeleteLoading(null)
    }
  }

  const handleView = async (scan) => {
    try {
      // Fetch full scan details
      const response = await axios.get(`/api/history/${scan.id}`)
      localStorage.setItem('lastAnalysis', JSON.stringify(response.data))
      navigate('/analysis')
    } catch (error) {
      console.error('Failed to fetch scan details:', error)
      alert('Failed to load scan details')
    }
  }

  const handleDownloadPDF = async (scanId, filename, e) => {
    e.stopPropagation()
    setPdfLoading(scanId)
    try {
      const response = await axios.post(`/api/report/pdf/${scanId}`, {}, {
        responseType: 'blob'
      })
      
      // Check if the response is actually a PDF
      const contentType = response.headers['content-type']
      if (contentType && contentType.includes('application/json')) {
        // Error response - convert blob to text and parse
        const text = await response.data.text()
        const error = JSON.parse(text)
        throw new Error(error.detail || 'Failed to generate PDF')
      }
      
      // Create download link
      const blob = new Blob([response.data], { type: 'application/pdf' })
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `security-report-${filename}-${scanId}.pdf`
      document.body.appendChild(a)
      a.click()
      window.URL.revokeObjectURL(url)
      document.body.removeChild(a)
    } catch (error) {
      console.error('Failed to download PDF:', error)
      alert(error.message || 'Failed to download PDF report. Please try again.')
    } finally {
      setPdfLoading(null)
    }
  }

  const toggleSelect = (scan) => {
    if (selectedScans.find(s => s.id === scan.id)) {
      setSelectedScans(selectedScans.filter(s => s.id !== scan.id))
    } else {
      if (selectedScans.length < 2) {
        setSelectedScans([...selectedScans, scan])
      }
    }
  }

  const getRiskColor = (score) => {
    if (score >= 7) return 'text-red-500 bg-red-500/10'
    if (score >= 4) return 'text-yellow-500 bg-yellow-500/10'
    return 'text-green-500 bg-green-500/10'
  }

  const getRiskLabel = (score) => {
    if (score >= 7) return 'High Risk'
    if (score >= 4) return 'Medium Risk'
    return 'Low Risk'
  }

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-950">
        <Navbar onLogout={onLogout} />
        <div className="flex items-center justify-center h-96">
          <Loader2 className="w-12 h-12 text-blue-500 animate-spin" />
        </div>
      </div>
    )
  }

  return (
    <div className="min-h-screen bg-slate-950">
      <Navbar onLogout={onLogout} />
      
      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Header */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          className="mb-8"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <h1 className="text-3xl font-bold text-white">Scan History</h1>
              <p className="text-gray-400 mt-1">
                View and compare your previous security scans
              </p>
            </div>
            
            <div className="flex gap-3">
              {selectedScans.length === 2 && (
                <motion.button
                  initial={{ opacity: 0, scale: 0.9 }}
                  animate={{ opacity: 1, scale: 1 }}
                  onClick={() => setCompareMode(true)}
                  className="px-4 py-2 bg-gradient-to-r from-blue-500 to-purple-500 text-white font-medium rounded-lg hover:from-blue-600 hover:to-purple-600 transition-all flex items-center gap-2"
                >
                  <BarChart3 className="w-4 h-4" />
                  Compare Selected
                </motion.button>
              )}
              
              <button
                onClick={() => {
                  setCompareMode(!compareMode)
                  setSelectedScans([])
                }}
                className={`px-4 py-2 rounded-lg font-medium transition-all ${
                  compareMode 
                    ? 'bg-blue-500 text-white' 
                    : 'bg-white/10 text-gray-300 hover:bg-white/20'
                }`}
              >
                {compareMode ? 'Cancel' : 'Compare Mode'}
              </button>
            </div>
          </div>
        </motion.div>

        {/* Stats Overview */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.1 }}
          className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8"
        >
          {[
            { 
              label: 'Total Scans', 
              value: scans.length, 
              icon: Shield,
              color: 'text-blue-400 bg-blue-500/10'
            },
            { 
              label: 'High Risk', 
              value: scans.filter(s => s.overall_risk_score >= 7).length,
              icon: AlertTriangle,
              color: 'text-red-400 bg-red-500/10'
            },
            { 
              label: 'This Week', 
              value: scans.filter(s => {
                const scanDate = new Date(s.created_at)
                const weekAgo = new Date()
                weekAgo.setDate(weekAgo.getDate() - 7)
                return scanDate >= weekAgo
              }).length,
              icon: Calendar,
              color: 'text-green-400 bg-green-500/10'
            },
            { 
              label: 'Avg Risk Score', 
              value: scans.length > 0 
                ? (scans.reduce((acc, s) => acc + s.overall_risk_score, 0) / scans.length).toFixed(1)
                : '0.0',
              icon: BarChart3,
              color: 'text-purple-400 bg-purple-500/10'
            },
          ].map((stat) => (
            <div key={stat.label} className="bg-slate-900/50 border border-white/10 rounded-xl p-4">
              <div className={`w-10 h-10 rounded-lg ${stat.color} flex items-center justify-center mb-3`}>
                <stat.icon className="w-5 h-5" />
              </div>
              <p className="text-2xl font-bold text-white">{stat.value}</p>
              <p className="text-gray-400 text-sm">{stat.label}</p>
            </div>
          ))}
        </motion.div>

        {/* Scan List */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.2 }}
        >
          <h2 className="text-xl font-bold text-white mb-4">Recent Scans</h2>
          
          {scans.length === 0 ? (
            <div className="bg-slate-900/50 border border-white/10 rounded-xl p-12 text-center">
              <Shield className="w-16 h-16 text-gray-600 mx-auto mb-4" />
              <h3 className="text-xl font-semibold text-white mb-2">No scans yet</h3>
              <p className="text-gray-400 mb-6">Upload a configuration file to start analyzing</p>
              <button
                onClick={() => navigate('/dashboard')}
                className="px-6 py-3 bg-gradient-to-r from-blue-500 to-purple-500 text-white font-semibold rounded-lg hover:from-blue-600 hover:to-purple-600 transition-all"
              >
                Start New Scan
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              {scans.map((scan, index) => (
                <motion.div
                  key={scan.id}
                  initial={{ opacity: 0, x: -20 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ delay: 0.05 * index }}
                  className={`bg-slate-900/50 border rounded-xl p-4 transition-all ${
                    selectedScans.find(s => s.id === scan.id)
                      ? 'border-blue-500 bg-blue-500/5'
                      : 'border-white/10 hover:border-white/20'
                  }`}
                >
                  <div className="flex items-center gap-4">
                    {/* Selection Checkbox */}
                    {compareMode && (
                      <button
                        onClick={() => toggleSelect(scan)}
                        className={`w-6 h-6 rounded border-2 flex items-center justify-center transition-colors ${
                          selectedScans.find(s => s.id === scan.id)
                            ? 'bg-blue-500 border-blue-500'
                            : 'border-gray-600 hover:border-gray-400'
                        }`}
                      >
                        {selectedScans.find(s => s.id === scan.id) && (
                          <svg className="w-4 h-4 text-white" fill="currentColor" viewBox="0 0 20 20">
                            <path fillRule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clipRule="evenodd" />
                          </svg>
                        )}
                      </button>
                    )}

                    {/* File Icon */}
                    <div className="w-12 h-12 rounded-lg bg-white/5 flex items-center justify-center">
                      <FileText className="w-6 h-6 text-blue-400" />
                    </div>

                    {/* Info */}
                    <div className="flex-1 min-w-0">
                      <h3 className="text-white font-medium truncate">{scan.filename}</h3>
                      <div className="flex items-center gap-3 text-sm text-gray-400">
                        <span className="flex items-center gap-1">
                          <Clock className="w-3 h-3" />
                          {new Date(scan.created_at).toLocaleString()}
                        </span>
                        <span>{scan.findings_count} findings</span>
                        {scan.secrets_count > 0 && (
                          <span className="text-red-400">{scan.secrets_count} secrets</span>
                        )}
                      </div>
                    </div>

                    {/* Risk Score */}
                    <div className={`px-3 py-1 rounded-full text-sm font-medium ${getRiskColor(scan.overall_risk_score)}`}>
                      {scan.overall_risk_score}
                    </div>

                    {/* Actions */}
                    <div className="flex items-center gap-2">
                      <button
                        onClick={(e) => handleDownloadPDF(scan.id, scan.filename, e)}
                        disabled={pdfLoading === scan.id}
                        className="p-2 hover:bg-blue-500/10 rounded-lg transition-colors text-gray-400 hover:text-blue-400 disabled:opacity-50"
                        title="Download PDF Report"
                      >
                        {pdfLoading === scan.id ? (
                          <Loader2 className="w-5 h-5 animate-spin" />
                        ) : (
                          <Download className="w-5 h-5" />
                        )}
                      </button>
                      <button
                        onClick={() => handleView(scan)}
                        className="p-2 hover:bg-white/10 rounded-lg transition-colors text-gray-400 hover:text-white"
                        title="View Details"
                      >
                        <ChevronRight className="w-5 h-5" />
                      </button>
                      <button
                        onClick={() => handleDelete(scan.id)}
                        disabled={deleteLoading === scan.id}
                        className="p-2 hover:bg-red-500/10 rounded-lg transition-colors text-gray-400 hover:text-red-400 disabled:opacity-50"
                        title="Delete"
                      >
                        {deleteLoading === scan.id ? (
                          <Loader2 className="w-5 h-5 animate-spin" />
                        ) : (
                          <Trash2 className="w-5 h-5" />
                        )}
                      </button>
                    </div>
                  </div>
                </motion.div>
              ))}
            </div>
          )}
        </motion.div>

        {/* Comparison Modal */}
        {compareMode && selectedScans.length === 2 && (
          <ScanComparison 
            scans={selectedScans} 
            onClose={() => {
              setCompareMode(false)
              setSelectedScans([])
            }}
          />
        )}
      </main>
    </div>
  )
}

// Comparison Component
function ScanComparison({ scans, onClose }) {
  const [scan1, scan2] = scans

  const improvements = scan2.overall_risk_score < scan1.overall_risk_score
  const riskChange = scan2.overall_risk_score - scan1.overall_risk_score

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/50 backdrop-blur-sm"
      onClick={onClose}
    >
      <motion.div
        initial={{ scale: 0.9, opacity: 0 }}
        animate={{ scale: 1, opacity: 1 }}
        className="bg-slate-900 border border-white/10 rounded-2xl p-6 max-w-2xl w-full max-h-[80vh] overflow-y-auto"
        onClick={e => e.stopPropagation()}
      >
        <div className="flex items-center justify-between mb-6">
          <h2 className="text-2xl font-bold text-white">Scan Comparison</h2>
          <button 
            onClick={onClose}
            className="text-gray-400 hover:text-white"
          >
            ✕
          </button>
        </div>

        <div className="grid grid-cols-3 gap-4 mb-6">
          <div className="text-center">
            <p className="text-gray-400 text-sm mb-1">First Scan</p>
            <p className="text-white font-medium">{new Date(scan1.created_at).toLocaleDateString()}</p>
            <p className="text-3xl font-bold text-red-500 mt-2">{scan1.overall_risk_score}</p>
          </div>
          
          <div className="text-center flex flex-col items-center justify-center">
            <p className="text-gray-400 text-sm mb-1">Change</p>
            <div className={`text-2xl font-bold ${improvements ? 'text-green-500' : 'text-red-500'}`}>
              {improvements ? '↓' : '↑'} {Math.abs(riskChange).toFixed(1)}
            </div>
            <p className="text-xs text-gray-500 mt-1">
              {improvements ? 'Improved' : 'Worsened'}
            </p>
          </div>
          
          <div className="text-center">
            <p className="text-gray-400 text-sm mb-1">Second Scan</p>
            <p className="text-white font-medium">{new Date(scan2.created_at).toLocaleDateString()}</p>
            <p className="text-3xl font-bold text-red-500 mt-2">{scan2.overall_risk_score}</p>
          </div>
        </div>

        <div className="space-y-4">
          <h3 className="text-lg font-semibold text-white">Detailed Comparison</h3>
          
          {[
            { label: 'Total Findings', v1: scan1.findings_count, v2: scan2.findings_count },
            { label: 'Secrets Found', v1: scan1.secrets_count, v2: scan2.secrets_count },
            { label: 'Risk Score', v1: scan1.overall_risk_score, v2: scan2.overall_risk_score },
          ].map(item => {
            const change = item.v2 - item.v1
            const improved = change < 0
            
            return (
              <div key={item.label} className="flex items-center justify-between p-3 bg-white/5 rounded-lg">
                <span className="text-gray-300">{item.label}</span>
                <div className="flex items-center gap-4">
                  <span className="text-white font-medium">{item.v1}</span>
                  <span className={`text-sm ${improved ? 'text-green-400' : change > 0 ? 'text-red-400' : 'text-gray-400'}`}>
                    {change === 0 ? '=' : improved ? `↓ ${Math.abs(change)}` : `↑ ${change}`}
                  </span>
                  <span className="text-white font-medium">{item.v2}</span>
                </div>
              </div>
            )
          })}
        </div>

        <button
          onClick={onClose}
          className="w-full mt-6 px-4 py-3 bg-white/10 text-white font-medium rounded-lg hover:bg-white/20 transition-colors"
        >
          Close Comparison
        </button>
      </motion.div>
    </motion.div>
  )
}

export default History
