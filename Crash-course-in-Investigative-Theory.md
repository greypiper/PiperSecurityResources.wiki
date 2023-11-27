```
Hunter Rebeiro

[@greypiperr]
[Piper Security]
```

# Content Overview

1) Introduction to Investigative Theory

2) The Investigative Cycle

3) Additional Reading


# Introduction to Investigative Theory

- Investigative theory is a concept that reaches across many industries
- Criminal justice and accounting (audits) are examples of where
    investigations require structure
- Cyber security borrows heavily from the criminal justice playbook
- Theory is just that: theory
    - The guidelines set by this crash course do not represent rules to live by
    - Your experience and judgement allows for theory to become practical
    - Take some; build some
- This course takes inspiration from standards set in criminal
    investigation, anecdotes from world class incident responders, and
    personal experience


# The Investigative Cycle

## Identification of Event

- Active Event or Inactive
    - Has the immediate threat been terminated?
    - Is the attack still progressing?
    - Is the actor still in the environment?
- Active Event
    - Immediate threats (like malware) have not been contained/terminated
    - Attack is still progressing
    - Actor is likely still in the environment
- Inactive Event
    - Immediate threats have been terminated
    - Attack progression has halted
    - Actor is no longer present (high confidence)


# Results Priority

- Primary
    - Identify directly weaponized identities
    - Identify vector of data-loss
    - Identify compromised assets
- Secondary
    - Identify additional potentially compromised identities
    - Investigate scope of data impact
    - Establish detailed timeline
    - Mitigate additional damage to affected assets and identities


## Selecting an Investigative Classification

- Active Event
    - Utilize SOP
       - How should the incident be documented?
       - Do other parties need to be informed immediately?
    - Establish guidelines
       - How long should the investigation run before escalation?
       - Are periodic reports needed?
    - Create rudimentary timeline
    - Find and terminate threat
- Inactive Event
    - Utilize SOP
    - Establish detailed timeline
    - Investigate Access vectors
    - Determine dwell time
    - Document Scope of Incident Impact


## SOP Utilization

**Standard Operating Procedures** are not meant to be the last word on a given
process, but should be treated as the first stop in an investigation if
applicable. The documents can often answer some (if not all) questions
during an initial response to an incident. This is especially important
during high-impact incidents, where the answers to questions on the
guideline checklist (see the following slides) may be answered
authoritatively.

Good judgement and learning when to ignore or divert from listed steps in
an SOP is a valuable tool, but can easily cause more issues than it
solves. Keeping track of failures in SOP utilization can help improve
response effectiveness during the ‘lessons learned’ stage of the IR cycle.


## Establishing Guidelines

During active events, ad hoc guidelines may need to be established. Having
a generalized checklist of questions to ask will help make this part of
the initial investigation easier to implement.

Guideline Checklist

- How long should an investigation run without escalation?
- Who needs to be informed?
- Who can be informed if needed (close hold)?
- Are periodic reports needed?
    - If so, how often?
- Permission to respond to critical assets (circumvention of escalation
    processes) if deemed compromised?
- What processes or decisions will need an on-call/leadership sign-off to
    initiate?
       - How long should the investigator(s) wait before contacting next in rotation/ladder?


## Timeline Generation

- Rudimentary
    - During an active event, a timeline is necessary to organize and generate
       leads based on available information
    - Focusing on a detailed timeline ignores the results priority of an active
       event
    - Defining ‘rudimentary’ globally is difficult, as margin of error acceptance
       can vary from org to org and incident to incident
          - Reasonable guidelines for ‘rudimentary’ may revolve around an 80% or higher
             confidence in a timeline event
          - This level of confidence should be enough to avoid consistently running into dead
             ends while still progressing an ongoing investigation
- Detailed
    - When an incident has transitioned from active to inactive, results priority
       can shift to more detail oriented and accurate results
    - From here on out, the acceptable confidence should move from 80% >= to 99% or
       higher


## Investigative Classification Cyclicity

![cyclicity](https://github.com/greypiper/PiperSecurityResources/blob/main/resources/images/investigatetheory/classification.png)

## Investigation Process

![process](https://github.com/greypiper/PiperSecurityResources/blob/main/resources/images/investigatetheory/process.png)

Regardless of incident classification, the same basic process
can be used for chronologically organizing tasks that need to
be executed in order for the next phase of an investigation
to take place. These tasks can be generalized with the
following titles:

- **Collection**
- **Analysis**
- **Lead Generation**
- **Validation**
- **Response**

‘Generalized’ is a key word here, as these tasks are often

cyclical and subject to change order in execution due to

various circumstantial requirements.


## Collection

**Collection** at its core is the acquisition of data relevant to the
investigation in question. Highly targeted gathering of specific sources or
data sets is the best approach, but often cannot be done from phase 1 as key
targets cannot be identified until lead generation has occurred in phase 3.

**Initial facts** are aggregated, documented, and otherwise collected at this
stage to progress the investigation into phase 2. These facts comprise the
limited and reasonably unquestionable information available upon detection or
reporting of an incident. This may include IP addresses, user identities,
GUIDs, detection logic, and many different relevant fields of data.


## Analysis

- Analysis and lead generation go hand-in-hand, but are still
    separate phases
- Analysis is the process of taking data from the **collection** stage
    and sifting out irrelevant information so that the remainder may
    generate leads
- The **initial facts** should be the first reviewed data – with
    additional collections supplemented as evidence or fuel for leads
- Categorization of high relevancy and low relevancy data is
    imperative at this stage
- While not illustrated in slide 12’s diagram, analysis may result in
    a return to the collection phase if inadequate information is
    provided


## Lead Generation

Leads are the building blocks of investigations -- and good leads are what allow meaningful
progress to be made

- Defining a ‘good lead’
    - Must be rooted in fact and not theoretical attack paths and plausible conclusions
    - Must be actionable
    - Must have enough detail and useful data to allow for action to take place
    - Must not compromise results priority
- Document your leads
    - Detailed logging of investigations is key to good report writing both periodically and post-incident
    - When explaining how A --> B --> C --> D, a trail of bread crumbs will make the process easier
    - If and when a lead does not produce a valuable result, the reasoning made to pursue it in the first place can
       help when backtracking – and may even help establish new leads from the same tree of data


## Validation

When validating leads, three questions can be asked to start the process:

- Where did the lead come from?
    - Human or Machine?
    - Is bias or unreliability likely to quickly invalidate the lead?
- What is the veracity of the claim or theory?
    - What observables generated the lead?
    - Based on previous experience (with valid and provided reasoning), is the lead likely to hold water?
- Is this lead likely to generate more rabbit holes than answers?
    - Good leads can sometimes reveal themselves to be a road with too many forks to follow upon further review
    - Know when to throw in the towel and move on to another lead

When a valid lead has been selected two goals will be pursued:

- Locating data relevant to the case that can enable progression
    - Make a note of sources where collected target data is likely to exist
    - Identify sources where uncollected target data is likely to exist
- Providing significant evidence to support the lead
    - Leave as few questions to be answered as possible
    - Document steps taken to come to a conclusion


## Response

**FOLLOW THE SOP**



# Additional Reading

- Introduction to Criminal Investigation: Processes, Practices and Thinking
- Incident Response and Computer Forensics, 3rd Edition