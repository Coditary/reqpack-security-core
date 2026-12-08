#include "rqp/security/validator.h"

#include "validator_internal.h"

#include "rqp/security/cyclonedx.h"
#include "rqp/security/json_util.h"
#include "rqp/security/security_log.h"

#include <boost/graph/graph_traits.hpp>

#include <filesystem>
#include <fstream>
#include <sstream>

Validator::Validator(PluginMetadataProvider* metadataProvider, const SecuritySettings& config)
	: config(config),
	  metadataProvider(metadataProvider),
	  database(config),
	  syncService(&this->database, metadataProvider, config),
	  securityGateway(metadataProvider, config),
	  matcher(metadataProvider, config) {}

Validator::~Validator() = default;

Graph* Validator::validate(Graph *graph) {
	this->lastFindings.clear();
	if (!this->config.security.enabled) {
		return graph;
	}
	if (graph == nullptr) {
		return nullptr;
	}

	const ValidationPolicy policy = validator_policy_from_config(this->config);
	std::vector<ValidationFinding> findings = this->prepareSecurityData(*graph);
	const std::vector<ValidationFinding> graphFindings = this->scanGraph(*graph);
	findings.insert(findings.end(), graphFindings.begin(), graphFindings.end());
	findings = validator_apply_rules(
		findings,
		this->config.security.allowVulnerabilityIds,
		this->config.security.ignoreVulnerabilityIds
	);
	this->lastFindings = findings;

	if (policy.generateReport) {
		this->generateReport(*graph, findings);
	}

	const std::vector<ValidationFinding> dispositionFindings = validator_internal::disposition_findings(*graph, findings);
	const ValidationDisposition disposition = validator_disposition(dispositionFindings, policy);
	if (disposition == ValidationDisposition::Abort) {
		return nullptr;
	}

	if (disposition == ValidationDisposition::Prompt && !this->requestUserDecision(dispositionFindings)) {
			return nullptr;
	}

	return graph;
}

std::vector<ValidationFinding> Validator::audit(Graph* graph) {
	this->lastFindings.clear();
	if (!this->config.security.enabled) {
		return {};
	}
	if (graph == nullptr) {
		return {};
	}

	std::vector<ValidationFinding> findings = this->prepareSecurityData(*graph);
	const std::vector<ValidationFinding> graphFindings = this->scanGraph(*graph);
	findings.insert(findings.end(), graphFindings.begin(), graphFindings.end());
	findings = validator_apply_rules(
		findings,
		this->config.security.allowVulnerabilityIds,
		this->config.security.ignoreVulnerabilityIds
	);
	this->lastFindings = findings;
	return findings;
}

const std::vector<ValidationFinding>& Validator::getLastFindings() const {
	return this->lastFindings;
}

void Validator::generateReport(const Graph& graph, const std::vector<ValidationFinding>& findings) const {
	std::string format = this->config.reports.format;
	if (format.empty() || format == "none") {
		format = "json";
	}

	std::string outputPath = this->config.reports.outputPath;
	if (outputPath.empty()) {
		outputPath = "reqpack-report.json";
	}

	std::string rendered;
	if (format == "cyclonedx") {
		if (this->config.reports.includeValidationFindings) {
			rendered = rqp_emit_cyclonedx_audit_vex_json(graph, findings, this->metadataProvider,
			                                             this->config.reports.includeDependencyGraph);
		} else {
			rendered = rqp_emit_cyclonedx_inventory_json(graph, this->metadataProvider,
			                                             this->config.reports.includeDependencyGraph);
		}
	} else {
		std::ostringstream stream;
		stream << "{\n  \"packages\": [\n";
		bool firstPackage = true;
		auto [vertexIt, vertexEnd] = boost::vertices(graph);
		for (; vertexIt != vertexEnd; ++vertexIt) {
			if (!firstPackage) {
				stream << ",\n";
			}
			firstPackage = false;
			const Package& package = graph[*vertexIt];
			stream << "    {\"system\": \"" << rqp_json_escape(package.system) << "\", \"name\": \""
			       << rqp_json_escape(package.name) << "\", \"version\": \"" << rqp_json_escape(package.version)
			       << "\"}";
		}
		stream << "\n  ]";
		if (this->config.reports.includeValidationFindings) {
			stream << ",\n  \"findings\": [\n";
			for (std::size_t index = 0; index < findings.size(); ++index) {
				const ValidationFinding& finding = findings[index];
				stream << "    {\"id\": \"" << rqp_json_escape(finding.id) << "\", \"severity\": \""
				       << rqp_json_escape(finding.severity) << "\", \"score\": " << finding.score
				       << ", \"package\": \"" << rqp_json_escape(finding.package.system);
				if (!finding.package.system.empty() && !finding.package.name.empty()) {
					stream << ':';
				}
				stream << rqp_json_escape(finding.package.name) << "\", \"message\": \""
				       << rqp_json_escape(finding.message) << "\"}";
				if (index + 1 < findings.size()) {
					stream << ',';
				}
				stream << '\n';
			}
			stream << "  ]";
		}
		if (this->config.reports.includeDependencyGraph) {
			stream << ",\n  \"dependencies\": [\n";
			bool firstEdge = true;
			auto [edgeIt, edgeEnd] = boost::edges(graph);
			for (; edgeIt != edgeEnd; ++edgeIt) {
				if (!firstEdge) {
					stream << ",\n";
				}
				firstEdge = false;
				const Package& from = graph[boost::source(*edgeIt, graph)];
				const Package& to = graph[boost::target(*edgeIt, graph)];
				stream << "    {\"from\": \"" << rqp_json_escape(from.system) << ':' << rqp_json_escape(from.name)
				       << "\", \"to\": \"" << rqp_json_escape(to.system) << ':' << rqp_json_escape(to.name) << "\"}";
			}
			stream << "\n  ]";
		}
		stream << "\n}\n";
		rendered = stream.str();
	}

	const std::filesystem::path path {outputPath};
	std::error_code error;
	if (!path.parent_path().empty()) {
		std::filesystem::create_directories(path.parent_path(), error);
		if (error) {
			security_log(SecurityLogLevel::Error, "security",
			             "failed to create report directory: " + path.parent_path().string());
			return;
		}
	}

	std::ofstream output(path, std::ios::binary);
	if (!output) {
		security_log(SecurityLogLevel::Error, "security", "failed to write report: " + outputPath);
		return;
	}
	output << rendered;
	if (!rendered.empty() && rendered.back() != '\n') {
		output << '\n';
	}
}
