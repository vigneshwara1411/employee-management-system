"use strict";
// Browser-side convenience only. All security checks happen in app.py,
// because anyone can change or switch off JavaScript.

document.addEventListener("submit", event => {
  const form = event.target;

  // Ask before deleting
  if (form.dataset.confirm && !confirm(form.dataset.confirm)) {
    event.preventDefault();
    return;
  }

  // Warn about big files before uploading
  const file = form.querySelector("input[type=file]");
  if (file && file.files[0] && file.files[0].size > 5 * 1024 * 1024) {
    event.preventDefault();
    alert("File must be 5 MB or smaller.");
    return;
  }

  const submitter = event.submitter;
  if (!event.defaultPrevented && submitter && submitter.matches("button")) {
    submitter.disabled = true;
    submitter.setAttribute("aria-busy", "true");
    submitter.textContent = "Saving...";
  }
});

const adminMenu = document.querySelector(".admin-menu");
const adminTopicPanel = document.querySelector("#admin-topic-details");

if (adminMenu && adminTopicPanel) {
  const topicTitle = adminTopicPanel.querySelector("#admin-topic-title");
  const topicStatus = adminTopicPanel.querySelector("#admin-topic-status");
  const topicContent = adminTopicPanel.querySelector("#admin-topic-content");
  const topics = {
    employees: {
      title: "1. Employee Management",
      points: [
        "Add new employees",
        "Edit employee details",
        "Delete employee records",
        "View all employee profile",
      ],
      local: ["create-account", "approvals", "accounts"],
    },
    attendance: {
      title: "2. Attendance Management",
      points: [
        "View daily attendance",
        "Track check-in / check-out",
        "View absent employees",
        "Manage attendance correction",
      ],
      remote: ["attendance"],
    },
    recruitment: {
      title: "3. Recruitment Management",
      points: [
        "Post new jobs",
        "View job applications",
        "Shortlist candidates",
        "Schedule interviews",
      ],
      remote: ["recruitment"],
    },
    leave: {
      title: "4. Leave Management",
      points: [
        "View leave requests",
        "Approve / reject leave",
        "Check leave balance",
        "Manage holidays",
      ],
      remote: ["leave"],
    },
    salary: {
      title: "5. Salary Management",
      points: [
        "Manage employee salary",
        "Generate salary slips",
        "View salary reports",
        "Manage bonuses and deductions",
      ],
      remote: ["salary"],
    },
    performance: {
      title: "6. Performance Management",
      points: [
        "Track employee performance",
        "View work progress",
        "Give performance ratings",
        "Manage employee tar",
      ],
      remote: ["performance"],
    },
    reports: {
      title: "7. Reports & Analytics",
      points: [
        "Employee reports",
        "Attendance reports",
        "Salary reports",
        "Recruitment reports",
      ],
      remote: ["analytics", "employees", "attendance", "salary", "recruitment"],
      local: ["reports"],
    },
    departments: {
      title: "8. Department Management",
      points: [
        "Create departments",
        "Assign department heads",
        "Manage employee positions",
        "Assign team members",
      ],
      local: ["departments", "accounts"],
    },
    roles: {
      title: "9. User & Role Management",
      points: [
        "Create HR / Manager accounts",
        "Assign login credentials",
        "Give access permissions",
        "Block or deactivate accounts",
      ],
      local: ["create-account", "approvals", "accounts"],
    },
    settings: {
      title: "10. System Settings & Notifications",
      points: [
        "Update company details",
        "Send company announcements",
        "Manage notifications",
        "View system activity logs",
      ],
      remote: ["settings"],
      local: ["security-log"],
    },
  };
  let latestTopicRequest = 0;

  async function showTopic(topicName) {
    const topic = topics[topicName];
    if (!topic) return;

    const requestId = ++latestTopicRequest;
    topicTitle.textContent = topic.title;
    topicStatus.textContent = "Loading details...";
    topicContent.replaceChildren();

    try {
      let remotePage = null;
      if (topic.remote && topic.remote.length) {
        const response = await fetch("/hr", { credentials: "same-origin" });
        if (!response.ok || response.redirected) {
          throw new Error("The HR details page could not be loaded.");
        }
        remotePage = new DOMParser().parseFromString(await response.text(), "text/html");
      }

      const sections = [];
      for (const sectionId of topic.remote || []) {
        const section = remotePage.getElementById(sectionId);
        if (!section) throw new Error(`Missing HR section: ${sectionId}`);
        sections.push(section);
      }
      for (const sectionId of topic.local || []) {
        const section = document.getElementById(sectionId);
        if (!section) throw new Error(`Missing dashboard section: ${sectionId}`);
        sections.push(section);
      }

      if (requestId !== latestTopicRequest) return;
      const fragment = document.createDocumentFragment();
      const pointsList = document.createElement("ul");
      pointsList.className = "admin-topic-points";
      for (const point of topic.points) {
        const item = document.createElement("li");
        item.textContent = point;
        pointsList.append(item);
      }
      fragment.append(pointsList);
      for (const section of sections) {
        const copy = section.cloneNode(true);
        copy.removeAttribute("id");
        fragment.append(copy);
      }
      topicContent.replaceChildren(fragment);
      topicStatus.textContent = "";
      adminTopicPanel.scrollIntoView({ behavior: "smooth", block: "start" });
      adminTopicPanel.focus({ preventScroll: true });
    } catch (error) {
      if (requestId !== latestTopicRequest) return;
      console.error("Could not load Admin topic details.", error);
      topicStatus.textContent = "Could not load these details. Refresh the page and try again.";
      adminTopicPanel.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  adminMenu.addEventListener("click", event => {
    const trigger = event.target.closest("summary[data-topic]");
    if (!trigger || !adminMenu.contains(trigger)) return;
    showTopic(trigger.dataset.topic);
  });
}

