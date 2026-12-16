// Package rfc7642 provides constants and concepts for SCIM 2.0 Definitions, Overview,
// Concepts, and Requirements per RFC 7642.
package rfc7642

// SCIM 2.0 Protocol Version & Architectural Roles.
// Reference: RFC 7642, Sections 1, 2 & 3
const (
	// SCIMVersion2 identifies version 2.0 of the SCIM specification suite.
	// Reference: RFC 7642, Section 1
	SCIMVersion2 = "2.0"

	// RoleClient represents a SCIM client (typically an Identity Provider or enterprise application)
	// that initiates provisioning requests to a SCIM service provider.
	// Reference: RFC 7642, Section 2
	RoleClient = "client"

	// RoleServiceProvider represents a SCIM service provider (typically a SaaS or cloud application)
	// that exposes SCIM REST endpoints and manages identity resources.
	// Reference: RFC 7642, Section 2
	RoleServiceProvider = "service_provider"
)

// Core SCIM Resource Concepts defined in the SCIM Definitions and Overview.
// Reference: RFC 7642, Sections 2 & 3
const (
	// ResourceUser represents an individual user identity account.
	// Reference: RFC 7642, Section 2
	ResourceUser = "User"

	// ResourceGroup represents a collection of resources (such as Users or nested Groups).
	// Reference: RFC 7642, Section 2
	ResourceGroup = "Group"
)

// SCIM Provisioning Use-Case Categories & Lifecycle Flows.
// Reference: RFC 7642, Section 3
const (
	// FlowCloudToCloud represents provisioning between two cloud-based domains (CSP to CSP).
	// Reference: RFC 7642, Section 3.1
	FlowCloudToCloud = "cloud_to_cloud"

	// FlowEnterpriseToCloud represents provisioning from an enterprise directory to a cloud service provider.
	// Reference: RFC 7642, Section 3.2
	FlowEnterpriseToCloud = "enterprise_to_cloud"

	// FlowSSOJustInTime represents single sign-on combined with SCIM account lifecycle management.
	// Reference: RFC 7642, Section 3.3
	FlowSSOJustInTime = "sso_lifecycle"

	// FlowTriggerBased represents asynchronous or event-driven synchronization between domains.
	// Reference: RFC 7642, Section 3.4
	FlowTriggerBased = "trigger_based"
)

// SCIM Identity Lifecycle Operations.
// Reference: RFC 7642, Sections 3.1–3.4
const (
	OperationCreate      = "create"
	OperationRead        = "read"
	OperationUpdate      = "update"
	OperationDelete      = "delete"
	OperationDeactivate  = "deactivate"
	OperationPasswordSet = "password_set"
	OperationBulk        = "bulk"
	OperationDiscover    = "discover"
)

// TriggerSource identifies the actor or system initiating a SCIM provisioning workflow.
// Reference: RFC 7642, Section 3
type TriggerSource string

const (
	TriggerSourceAdministrator TriggerSource = "administrator"
	TriggerSourceEndUser       TriggerSource = "end_user"
	TriggerSourceAutomated     TriggerSource = "automated"
)
