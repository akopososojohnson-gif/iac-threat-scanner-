import { motion } from 'framer-motion'
import Navbar from '../components/Navbar'
import { Shield, Github, BookOpen, Code, Brain, Lock } from 'lucide-react'

function About({ onLogout }) {
  const technologies = [
    { name: 'FastAPI', description: 'High-performance Python web framework', icon: Code },
    { name: 'React', description: 'Modern UI library with hooks', icon: Code },
    { name: 'Tailwind CSS', description: 'Utility-first CSS framework', icon: Code },
    { name: 'NetworkX', description: 'Graph analysis and visualization', icon: Brain },
    { name: 'PyDatalog', description: 'Logical rule engine', icon: Brain },
    { name: 'PyYAML', description: 'YAML parsing and validation', icon: Code },
  ]

  const rules = [
    { category: 'Privilege Escalation', count: 3, description: 'Root user, privileged mode, dangerous capabilities' },
    { category: 'Information Disclosure', count: 4, description: 'Exposed databases, sensitive files, debug mode' },
    { category: 'Credential Exposure', count: 3, description: 'Hardcoded passwords, API keys, connection strings' },
    { category: 'Denial of Service', count: 2, description: 'Missing resource limits, exposed management' },
    { category: 'Supply Chain', count: 3, description: 'Latest tags, deprecated images, untrusted registries' },
  ]

  return (
    <div className="min-h-screen bg-slate-950">
      <Navbar onLogout={onLogout} />
      
      <main className="max-w-4xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Header */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          className="text-center mb-12"
        >
          <div className="inline-flex items-center justify-center w-20 h-20 rounded-2xl bg-gradient-to-br from-primary-500 to-purple-600 mb-6">
            <Shield className="w-10 h-10 text-white" />
          </div>
          <h1 className="text-4xl font-bold text-white mb-4">
            About <span className="text-gradient">IaC Threat Scanner</span>
          </h1>
          <p className="text-gray-400 text-lg">
            Academic research project for automated Infrastructure-as-Code security analysis
          </p>
        </motion.div>

        {/* Overview */}
        <motion.section
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.1 }}
          className="card mb-8"
        >
          <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
            <BookOpen className="w-6 h-6 text-primary-400" />
            Project Overview
          </h2>
          <p className="text-gray-300 mb-4">
            This tool performs static analysis on Docker Compose and Kubernetes configuration files 
            to identify security vulnerabilities before deployment. It combines deterministic parsing 
            with logical rule-based analysis for explainable, verifiable results.
          </p>
          <p className="text-gray-300">
            Unlike machine learning approaches that act as "black boxes," our rule-based system 
            provides clear explanations for each finding, making it ideal for educational purposes 
            and security audits.
          </p>
        </motion.section>

        {/* How It Works */}
        <motion.section
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.2 }}
          className="card mb-8"
        >
          <h2 className="text-2xl font-bold text-white mb-4">How It Works</h2>
          <div className="space-y-4">
            {[
              { step: 1, title: 'Parse', desc: 'YAML/JSON parsing with schema validation' },
              { step: 2, title: 'Graph', desc: 'Build NetworkX graph of services, networks, volumes' },
              { step: 3, title: 'Analyze', desc: 'Apply 15+ security rules using PyDatalog' },
              { step: 4, title: 'Score', desc: 'CVSS-inspired risk scoring algorithm' },
              { step: 5, title: 'Report', desc: 'Generate prioritized findings with remediation' },
            ].map((item) => (
              <div key={item.step} className="flex items-center gap-4">
                <div className="w-10 h-10 rounded-full bg-primary-500/20 flex items-center justify-center flex-shrink-0">
                  <span className="text-primary-400 font-bold">{item.step}</span>
                </div>
                <div>
                  <h3 className="text-white font-medium">{item.title}</h3>
                  <p className="text-gray-400 text-sm">{item.desc}</p>
                </div>
              </div>
            ))}
          </div>
        </motion.section>

        {/* Security Rules */}
        <motion.section
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.3 }}
          className="card mb-8"
        >
          <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
            <Lock className="w-6 h-6 text-primary-400" />
            Security Rules ({rules.reduce((acc, r) => acc + r.count, 0)} total)
          </h2>
          <div className="grid sm:grid-cols-2 gap-4">
            {rules.map((rule) => (
              <div key={rule.category} className="p-4 bg-white/5 rounded-lg">
                <div className="flex items-center justify-between mb-2">
                  <h3 className="text-white font-medium">{rule.category}</h3>
                  <span className="px-2 py-1 bg-primary-500/20 text-primary-400 rounded text-xs">
                    {rule.count} rules
                  </span>
                </div>
                <p className="text-gray-400 text-sm">{rule.description}</p>
              </div>
            ))}
          </div>
        </motion.section>

        {/* Technologies */}
        <motion.section
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.4 }}
          className="card mb-8"
        >
          <h2 className="text-2xl font-bold text-white mb-4">Technology Stack</h2>
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {technologies.map((tech) => {
              const Icon = tech.icon
              return (
                <div key={tech.name} className="flex items-center gap-3 p-3 bg-white/5 rounded-lg">
                  <div className="w-10 h-10 rounded-lg bg-primary-500/20 flex items-center justify-center">
                    <Icon className="w-5 h-5 text-primary-400" />
                  </div>
                  <div>
                    <h3 className="text-white font-medium">{tech.name}</h3>
                    <p className="text-gray-400 text-xs">{tech.description}</p>
                  </div>
                </div>
              )
            })}
          </div>
        </motion.section>

        {/* Academic Context */}
        <motion.section
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.5 }}
          className="card"
        >
          <h2 className="text-2xl font-bold text-white mb-4">Academic Context</h2>
          <p className="text-gray-300 mb-4">
            This project demonstrates <strong>Static Application Security Testing (SAST)</strong> for 
            Infrastructure-as-Code, filling the gap between manual review (accurate but slow) and 
            generic linters (fast but limited).
          </p>
          <p className="text-gray-300 mb-4">
            Key research concepts: <strong>Shift-Left Security</strong>, <strong>DevSecOps</strong>, 
            <strong>Explainable AI</strong> (using logical rules instead of neural networks), and 
            <strong>Graph-based Analysis</strong> for reachability analysis.
          </p>
          <div className="flex items-center gap-2 text-sm text-gray-400">
            <Github className="w-4 h-4" />
            <span>Open source project for educational purposes</span>
          </div>
        </motion.section>
      </main>
    </div>
  )
}

export default About
