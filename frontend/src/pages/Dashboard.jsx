import { useState } from 'react'
import { motion } from 'framer-motion'
import { useNavigate } from 'react-router-dom'
import Navbar from '../components/Navbar'
import FileUpload from '../components/FileUpload'
import { Shield, FileCode, Zap, Lock, ChevronRight } from 'lucide-react'

function Dashboard({ onLogout }) {
  const navigate = useNavigate()
  const [recentScans, setRecentScans] = useState([])

  const handleAnalysisComplete = (data) => {
    // Store results and navigate to analysis page
    localStorage.setItem('lastAnalysis', JSON.stringify(data))
    
    // Add to recent scans
    setRecentScans(prev => [{
      id: Date.now(),
      filename: data.filename,
      timestamp: new Date().toISOString(),
      riskScore: data.overall_risk_score,
      threatsCount: data.threats?.length || 0
    }, ...prev].slice(0, 5))
    
    navigate('/analysis')
  }

  const features = [
    {
      icon: FileCode,
      title: 'Parse IaC Files',
      description: 'Analyze Docker Compose, Kubernetes, Terraform, and Ansible configurations'
    },
    {
      icon: Zap,
      title: 'Detect Threats',
      description: 'Identify 15+ security vulnerabilities using logical rules'
    },
    {
      icon: Lock,
      title: 'Find Secrets',
      description: 'Detect hardcoded passwords, API keys, and credentials'
    },
    {
      icon: Shield,
      title: 'Risk Scoring',
      description: 'CVSS-inspired scoring for threat prioritization'
    }
  ]

  return (
    <div className="min-h-screen bg-slate-950">
      <Navbar onLogout={onLogout} />
      
      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Hero */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          className="text-center mb-12"
        >
          <h1 className="text-4xl md:text-5xl font-bold text-white mb-4">
            Analyze Your <span className="bg-gradient-to-r from-blue-400 to-purple-400 bg-clip-text text-transparent">Infrastructure</span>
          </h1>
          <p className="text-gray-400 text-lg max-w-2xl mx-auto">
            Upload your Infrastructure as Code files (Docker Compose, Kubernetes, 
            Terraform, Ansible) to detect security vulnerabilities and hardcoded secrets.
          </p>
        </motion.div>

        {/* Upload Section */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.1 }}
          className="max-w-2xl mx-auto mb-16"
        >
          <div className="bg-slate-900/50 backdrop-blur border border-white/10 rounded-xl p-6">
            <h2 className="text-xl font-semibold text-white mb-6 flex items-center gap-2">
              <Shield className="w-5 h-5 text-blue-400" />
              Upload Configuration
            </h2>
            <FileUpload onAnalysisComplete={handleAnalysisComplete} />
          </div>
        </motion.div>

        {/* Recent Scans */}
        {recentScans.length > 0 && (
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.2 }}
            className="max-w-2xl mx-auto mb-16"
          >
            <h2 className="text-xl font-bold text-white mb-4">Recent Scans</h2>
            <div className="space-y-3">
              {recentScans.map((scan) => (
                <motion.div
                  key={scan.id}
                  initial={{ opacity: 0, x: -20 }}
                  animate={{ opacity: 1, x: 0 }}
                  className="bg-slate-900/50 border border-white/10 rounded-lg p-4 flex items-center justify-between cursor-pointer hover:bg-white/5 transition-colors"
                  onClick={() => navigate('/analysis')}
                >
                  <div>
                    <p className="text-white font-medium">{scan.filename}</p>
                    <p className="text-gray-400 text-sm">
                      {new Date(scan.timestamp).toLocaleString()}
                    </p>
                  </div>
                  <div className="flex items-center gap-4">
                    <div className="text-right">
                      <p className={`text-lg font-bold ${
                        scan.riskScore >= 7 ? 'text-red-500' :
                        scan.riskScore >= 4 ? 'text-yellow-500' :
                        'text-green-500'
                      }`}>
                        {scan.riskScore.toFixed(1)}
                      </p>
                      <p className="text-gray-400 text-xs">Risk Score</p>
                    </div>
                    <ChevronRight className="w-5 h-5 text-gray-400" />
                  </div>
                </motion.div>
              ))}
            </div>
          </motion.div>
        )}

        {/* Features */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.3 }}
        >
          <h2 className="text-2xl font-bold text-white text-center mb-8">
            How It Works
          </h2>
          
          <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-6">
            {features.map((feature, idx) => {
              const Icon = feature.icon
              return (
                <motion.div
                  key={feature.title}
                  initial={{ opacity: 0, y: 20 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: 0.4 + idx * 0.1 }}
                  className="bg-slate-900/50 border border-white/10 rounded-xl p-6 hover:bg-white/5 transition-colors"
                >
                  <div className="w-12 h-12 rounded-xl bg-blue-500/20 flex items-center justify-center mb-4">
                    <Icon className="w-6 h-6 text-blue-400" />
                  </div>
                  <h3 className="text-lg font-semibold text-white mb-2">
                    {feature.title}
                  </h3>
                  <p className="text-gray-400 text-sm">
                    {feature.description}
                  </p>
                </motion.div>
              )
            })}
          </div>
        </motion.div>
      </main>
    </div>
  )
}

export default Dashboard
